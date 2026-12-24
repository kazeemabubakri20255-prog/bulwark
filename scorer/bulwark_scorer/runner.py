"""bulwark:detections -> enrich + score -> bulwark:decisions"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import signal
import socket
import time
from collections import defaultdict

import redis

from .enrichment import AbuseIPDB, Allowlist, Enricher, IntelFile, IpIntel, TorExitList
from .scoring import Context, ScoringConfig, score_detection
from .ulid import new_ulid

log = logging.getLogger("bulwark.scorer")

STREAM_IN = "bulwark:detections"
STREAM_OUT = "bulwark:decisions"
GROUP = "scorer"
KNOWN_GOOD_PREFIX = "bulwark:known_good:"
HEARTBEAT_KEY = "bulwark:scorer:heartbeat"


def _parse_ts(value: str) -> float:
    from datetime import datetime

    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


class Scorer:
    def __init__(
        self,
        r: redis.Redis,
        enricher: Enricher,
        cfg: ScoringConfig,
        consumer: str,
        signing_key: bytes = b"",
    ) -> None:
        self.r = r
        self.signing_key = signing_key
        self.enricher = enricher
        self.cfg = cfg
        self.consumer = consumer
        self.running = True
        # src_ip -> {rule_id: last fired}
        self.history: dict[str, dict[str, float]] = defaultdict(dict)

    def remember(self, det: dict) -> None:
        at = _parse_ts(det["last_seen"])
        for ip in self._ips(det):
            self.history[ip][det["rule_id"]] = at

    def _ips(self, det: dict) -> list[str]:
        return [det["key_value"]] if det["key_field"] == "src_ip" else []

    def recent_rules(self, ip: str, at: float) -> set[str]:
        horizon = at - self.cfg.correlation_window_s
        return {rule for rule, t in self.history.get(ip, {}).items() if horizon <= t <= at}

    def known_good(self, det: dict, at: float) -> bool:
        if det["key_field"] != "src_ip":
            return False
        ip = det["key_value"]
        horizon = at - self.cfg.known_good_window_s
        for user in det.get("usernames", [])[:20]:
            t = self.r.zscore(KNOWN_GOOD_PREFIX + user, ip)
            if t is not None and horizon <= t <= at:
                return True
        return False

    def intel_for(self, det: dict) -> IpIntel:
        if det["key_field"] == "src_ip":
            return self.enricher.enrich(det["key_value"])
        # account-keyed (R4, R6 per user): use the worst source IP
        candidates = [self.enricher.enrich(ip) for ip in det.get("src_ips", [])[:20]]
        if not candidates:
            return IpIntel(ip="0.0.0.0", scope="private")
        return max(candidates, key=lambda i: ((i.abuse_confidence or 0), i.hosting, i.is_tor))

    def score(self, det: dict):
        at = _parse_ts(det["last_seen"])
        ip = det["key_value"] if det["key_field"] == "src_ip" else None
        ctx = Context(
            intel=self.intel_for(det),
            other_rules_recent=self.recent_rules(ip, at) if ip else set(),
            known_good=self.known_good(det, at),
        )
        decision = score_detection(det, ctx, self.cfg, decision_id=new_ulid())
        self.remember(det)
        return decision

    def ensure_group(self) -> None:
        try:
            self.r.xgroup_create(STREAM_IN, GROUP, id="0", mkstream=True)
        except redis.ResponseError as exc:
            if "BUSYGROUP" not in str(exc):
                raise

    def handle(self, entries) -> int:
        pipe = self.r.pipeline(transaction=False)
        for entry_id, fields in entries:
            try:
                det = json.loads(fields["detection"])
                decision = self.score(det)
            except Exception:
                log.exception("could not score %s", entry_id)
                pipe.xack(STREAM_IN, GROUP, entry_id)
                continue
            payload = decision.to_json()
            fields = {"decision": payload}
            if self.signing_key:
                # the responder refuses decisions without a valid signature
                fields["sig"] = hmac.new(
                    self.signing_key, payload.encode(), hashlib.sha256
                ).hexdigest()
            pipe.xadd(STREAM_OUT, fields, maxlen=100_000, approximate=True)
            log.info("DECISION %s", decision.summary)
            pipe.xack(STREAM_IN, GROUP, entry_id)
        pipe.execute()
        return len(entries)

    def last_delivered(self) -> tuple[int, int]:
        for g in self.r.xinfo_groups(STREAM_IN):
            if g["name"] == GROUP:
                ms, seq = g["last-delivered-id"].split("-")
                return int(ms), int(seq)
        return (0, 0)

    def start(self) -> None:
        self.ensure_group()
        upto = self.last_delivered()
        start = f"{int((time.time() - self.cfg.correlation_window_s) * 1000)}-0"
        pending = self.r.xreadgroup(GROUP, self.consumer, {STREAM_IN: "0"}, count=10_000)
        pending_ids = {eid for _, entries in pending or [] for eid, _ in entries}
        rebuilt = 0
        for entry_id, fields in self.r.xrange(STREAM_IN, min=start, max="+"):
            ms, seq = (int(x) for x in entry_id.split("-"))
            if (ms, seq) > upto:
                break
            if entry_id not in pending_ids:
                self.remember(json.loads(fields["detection"]))
                rebuilt += 1
        log.info(
            "warm-up: rule history from %d recent detections, %d pending", rebuilt, len(pending_ids)
        )
        for _, entries in pending or []:
            self.handle(entries)

    def step(self, block_ms: int = 1000) -> int:
        self.r.set(HEARTBEAT_KEY, str(time.time()), ex=30)
        batch = self.r.xreadgroup(GROUP, self.consumer, {STREAM_IN: ">"}, count=200, block=block_ms)
        return sum(self.handle(entries) for _, entries in batch or [])

    def run(self) -> None:
        self.start()
        log.info("scorer running (block >= %d, escalate >= %d)", self.cfg.block, self.cfg.escalate)
        while self.running:
            self.step()

    def stop(self, *_):
        self.running = False


def build_enricher(r: redis.Redis | None) -> Enricher:
    allow = [c.strip() for c in os.environ.get("ALLOWLIST", "").split(",") if c.strip()]
    key = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
    return Enricher(
        allowlist=Allowlist(allow),
        intel_file=IntelFile.load(os.environ.get("INTEL_FILE")),
        abuseipdb=AbuseIPDB(key, cache=r) if key else None,
        tor=TorExitList.load(os.environ.get("TOR_EXIT_LIST")),
    )


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    r = redis.from_url(os.environ.get("REDIS_URL", "redis://redis:6379/0"), decode_responses=True)
    cfg = ScoringConfig.load(os.environ.get("SCORING_CONFIG", "/etc/bulwark/scoring.yaml"))
    enricher = build_enricher(r)
    log.info(
        "enrichment: intel file=%s, abuseipdb=%s, tor list=%d IPs, allowlist=%d ranges",
        bool(enricher.intel_file.entries),
        enricher.abuseipdb is not None,
        len(enricher.tor.ips),
        len(enricher.allowlist.nets),
    )
    key = os.environ.get("SIGNING_KEY", "").encode()
    if not key:
        log.warning(
            "SIGNING_KEY not set: decisions go out unsigned and the responder will refuse them"
        )
    scorer = Scorer(
        r, enricher, cfg, consumer=os.environ.get("CONSUMER", socket.gethostname()), signing_key=key
    )
    signal.signal(signal.SIGTERM, scorer.stop)
    signal.signal(signal.SIGINT, scorer.stop)
    scorer.run()


if __name__ == "__main__":
    main()
