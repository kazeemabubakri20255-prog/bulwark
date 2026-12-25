"""bulwark:auth -> engine -> bulwark:detections"""

from __future__ import annotations

import json
import logging
import os
import signal
import socket
import time

import redis

from .engine import DetectionEngine
from .events import Event, parse_ts
from .rules import load_rules

log = logging.getLogger("bulwark.engine")

STREAM_IN = "bulwark:auth"
STREAM_OUT = "bulwark:detections"
GROUP = "engine"
HEARTBEAT_KEY = "bulwark:engine:heartbeat"
KNOWN_GOOD_PREFIX = "bulwark:known_good:"  # zset per user: src_ip -> ts
KNOWN_GOOD_TTL_S = 7 * 24 * 3600


def _ms_id(epoch_s: float) -> str:
    return f"{int(epoch_s * 1000)}-0"


class Runner:
    def __init__(
        self,
        r: redis.Redis,
        engine: DetectionEngine,
        consumer: str,
        max_event_age_s: float | None = None,
    ) -> None:
        self.r = r
        self.engine = engine
        self.consumer = consumer
        # events older than this still fill the windows but never raise a detection,
        # so a backlog after downtime can't turn into bans for attacks long over
        self.max_event_age_s = max_event_age_s
        self.running = True

    def ensure_group(self) -> None:
        try:
            self.r.xgroup_create(STREAM_IN, GROUP, id="0", mkstream=True)
            log.info("created consumer group %s on %s", GROUP, STREAM_IN)
        except redis.ResponseError as exc:
            if "BUSYGROUP" not in str(exc):
                raise

    def last_delivered(self) -> str:
        for g in self.r.xinfo_groups(STREAM_IN):
            if g["name"] == GROUP:
                return g["last-delivered-id"]
        return "0-0"

    def warm_up(self) -> None:
        # replay the longest window so in-progress attacks aren't missed,
        # and restore cooldowns so we don't re-alert on ones already reported
        upto = self.last_delivered()
        if upto == "0-0":
            return
        upto_s = int(upto.split("-")[0]) / 1000
        start = _ms_id(upto_s - self.engine.max_window_s)
        replayed = 0
        for _entry_id, fields in self._scan(STREAM_IN, start, upto):
            self.engine.process(Event.from_json(fields["event"]), emit=False)
            replayed += 1

        restored = 0
        start = _ms_id(time.time() - self.engine.max_cooldown_s)
        for _, fields in self._scan(STREAM_OUT, start, "+"):
            d = json.loads(fields["detection"])
            self.engine.restore_cooldown(
                d["rule_id"], d["key_field"], d["key_value"], parse_ts(d["last_seen"])
            )
            restored += 1
        log.info("warm-up: replayed %d events, restored %d cooldowns", replayed, restored)

    def _scan(self, stream: str, start: str, end: str, batch: int = 1000):
        while True:
            chunk = self.r.xrange(stream, min=start, max=end, count=batch)
            if not chunk:
                return
            yield from chunk
            if len(chunk) < batch:
                return
            last = chunk[-1][0]
            ms, seq = last.split("-")
            start = f"{ms}-{int(seq) + 1}"

    def handle(self, entries) -> int:
        published = 0
        pipe = self.r.pipeline(transaction=False)
        for entry_id, fields in entries:
            try:
                event = Event.from_json(fields["event"])
            except (KeyError, ValueError, json.JSONDecodeError):
                log.exception("skipping unreadable entry %s", entry_id)
                pipe.xack(STREAM_IN, GROUP, entry_id)
                continue
            stale = (
                self.max_event_age_s is not None and time.time() - event.ts > self.max_event_age_s
            )
            dets = self.engine.process(event, emit=not stale)
            for det in dets:
                pipe.xadd(
                    STREAM_OUT, {"detection": det.to_json()}, maxlen=100_000, approximate=True
                )
                log.info(
                    "DETECTION %s %s score=%d %s",
                    det.rule_id,
                    det.key_value,
                    det.base_score,
                    det.summary,
                )
                published += 1
            if (
                event.outcome == "success"
                and not dets
                and not self.engine.recently_flagged(event.src_ip, event.ts)
            ):
                # used by the scorer's known-good rule
                key = KNOWN_GOOD_PREFIX + event.username
                pipe.zadd(key, {event.src_ip: event.ts})
                pipe.zremrangebyscore(key, "-inf", event.ts - KNOWN_GOOD_TTL_S)
                pipe.expire(key, KNOWN_GOOD_TTL_S)
            pipe.xack(STREAM_IN, GROUP, entry_id)
        pipe.execute()
        return published

    def run(self) -> None:
        self.start()
        log.info("engine running: %d rules, consumer %s", len(self.engine.rules), self.consumer)
        while self.running:
            self.step()

    def start(self) -> None:
        self.ensure_group()
        self.warm_up()
        pending = self.r.xreadgroup(GROUP, self.consumer, {STREAM_IN: "0"}, count=10_000)
        for _, entries in pending or []:
            self.handle(entries)

    def step(self, block_ms: int = 1000) -> int:
        self.r.set(HEARTBEAT_KEY, str(time.time()), ex=30)
        batch = self.r.xreadgroup(GROUP, self.consumer, {STREAM_IN: ">"}, count=500, block=block_ms)
        return sum(self.handle(entries) for _, entries in batch or [])

    def stop(self, *_):
        self.running = False


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    rules = load_rules(os.environ.get("RULES_DIR", "/etc/bulwark/rules"))
    r = redis.from_url(os.environ.get("REDIS_URL", "redis://redis:6379/0"), decode_responses=True)
    runner = Runner(
        r,
        DetectionEngine(rules),
        consumer=os.environ.get("CONSUMER", socket.gethostname()),
        max_event_age_s=float(os.environ.get("MAX_EVENT_AGE_S", "300")),
    )
    signal.signal(signal.SIGTERM, runner.stop)
    signal.signal(signal.SIGINT, runner.stop)
    runner.run()


if __name__ == "__main__":
    main()
