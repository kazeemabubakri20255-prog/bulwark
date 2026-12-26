"""Pre-block known-bad IPs from a threat feed by emitting signed block decisions."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import time
import urllib.request
import uuid
from dataclasses import dataclass, field
from pathlib import Path

import redis
import yaml

STREAM_OUT = "bulwark:decisions"
ACTIVE_BANS = "bulwark:bans:active"
HEARTBEAT = "bulwark:preblock:heartbeat"


@dataclass
class Candidate:
    ip: str
    confidence: int
    hosting: bool | None
    source: str


@dataclass
class Config:
    enabled: bool = False
    min_confidence: int = 95
    hosting_only: bool = True
    every_s: int = 600
    max_per_run: int = 20
    feed_file: str = ""
    abuseipdb_key: str = ""
    abuseipdb_limit: int = 1000
    signing_key: bytes = b""
    allowlist: list = field(default_factory=list)

    @classmethod
    def from_env(cls, env=os.environ):
        return cls(
            enabled=env.get("PREBLOCK_ENABLED", "0") == "1",
            min_confidence=int(env.get("PREBLOCK_MIN_CONFIDENCE", "95")),
            hosting_only=env.get("PREBLOCK_HOSTING_ONLY", "1") == "1",
            every_s=int(env.get("PREBLOCK_EVERY_S", "600")),
            max_per_run=int(env.get("PREBLOCK_MAX_PER_RUN", "20")),
            feed_file=env.get("PREBLOCK_FEED_FILE", ""),
            abuseipdb_key=env.get("ABUSEIPDB_API_KEY", ""),
            abuseipdb_limit=int(env.get("ABUSEIPDB_BLACKLIST_LIMIT", "1000")),
            signing_key=env.get("SIGNING_KEY", "").encode(),
            allowlist=parse_prefixes(env.get("ALLOWLIST", "")),
        )


def parse_prefixes(spec: str) -> list:
    nets = []
    for part in spec.replace(",", " ").split():
        try:
            nets.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            continue
    return nets


def allowlisted(ip: str, nets: list) -> bool:
    addr = ipaddress.ip_address(ip)
    return any(addr.version == n.version and addr in n for n in nets)


def read_feed_file(path: str) -> list[Candidate]:
    if not path or not Path(path).exists():
        return []
    data = yaml.safe_load(Path(path).read_text()) or {}
    out = []
    for e in data.get("entries", []):
        ip = str(e.get("ip", "")).strip()
        if not ip:
            continue
        hosting = e.get("hosting")
        out.append(Candidate(ip, int(e.get("confidence", 0)), hosting, "feed-file"))
    return out


def read_abuseipdb_blacklist(
    key: str, minimum: int, limit: int, opener=urllib.request.urlopen
) -> list[Candidate]:
    req = urllib.request.Request(
        f"https://api.abuseipdb.com/api/v2/blacklist?confidenceMinimum={minimum}&limit={limit}",
        headers={"Key": key, "Accept": "application/json"},
    )
    with opener(req, timeout=10) as resp:
        data = json.loads(resp.read().decode())
    return [
        Candidate(str(e["ipAddress"]), int(e.get("abuseConfidenceScore", 0)), None, "abuseipdb")
        for e in data.get("data", [])
    ]


def valid_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def select(candidates: list[Candidate], cfg: Config, active: set[str]) -> list[Candidate]:
    seen, chosen = set(), []
    for c in candidates:
        if c.ip in seen or c.ip in active or not valid_ip(c.ip):
            continue
        if c.confidence < cfg.min_confidence:
            continue
        if cfg.hosting_only and not c.hosting:
            continue
        if allowlisted(c.ip, cfg.allowlist):
            continue
        seen.add(c.ip)
        chosen.append(c)
        if len(chosen) >= cfg.max_per_run:
            break
    return chosen


def build_decision(c: Candidate) -> dict:
    reason = f"on a threat feed at {c.confidence}% abuse confidence ({c.source})"
    return {
        "decision_id": uuid.uuid4().hex,
        "detection_id": "",
        "rule_id": "FEED",
        "rule_name": "threat feed",
        "key_field": "src_ip",
        "key_value": c.ip,
        "base_score": 100,
        "score": 100,
        "verdict": "block",
        "actions": [
            {"type": "block_ip", "target": c.ip},
            {"type": "notify", "target": c.ip},
        ],
        "reasons": [{"points": 100, "reason": reason}],
        "intel": {
            "ip": c.ip,
            "abuse_confidence": c.confidence,
            "hosting": bool(c.hosting),
            "sources": [c.source],
        },
        "summary": f"PRE-BLOCK src_ip={c.ip}: {reason}",
        "evidence_last_seen": "",
    }


def sign(key: bytes, payload: str) -> str:
    return hmac.new(key, payload.encode(), hashlib.sha256).hexdigest()


def gather(cfg: Config) -> list[Candidate]:
    cands = read_feed_file(cfg.feed_file)
    if cfg.abuseipdb_key:
        try:
            cands += read_abuseipdb_blacklist(
                cfg.abuseipdb_key, cfg.min_confidence, cfg.abuseipdb_limit
            )
        except Exception:
            pass
    return cands


def run_once(r: redis.Redis, cfg: Config) -> int:
    active = set(r.hkeys(ACTIVE_BANS) or [])
    active = {a.decode() if isinstance(a, bytes) else a for a in active}
    chosen = select(gather(cfg), cfg, active)
    pipe = r.pipeline(transaction=False)
    for c in chosen:
        payload = json.dumps(build_decision(c), separators=(",", ":"))
        fields = {"decision": payload}
        if cfg.signing_key:
            fields["sig"] = sign(cfg.signing_key, payload)
        pipe.xadd(STREAM_OUT, fields, maxlen=100_000, approximate=True)
    pipe.execute()
    return len(chosen)


def main() -> None:
    cfg = Config.from_env()
    r = redis.from_url(os.environ.get("REDIS_URL", "redis://redis:6379/0"))
    while True:
        r.set(HEARTBEAT, time.time(), ex=cfg.every_s + 30)
        if cfg.enabled:
            try:
                n = run_once(r, cfg)
                if n:
                    print(f"pre-blocked {n} IP(s) from the feed", flush=True)
            except Exception as exc:
                print(f"preblock run failed: {exc}", flush=True)
        time.sleep(cfg.every_s)


if __name__ == "__main__":
    main()
