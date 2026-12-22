"""Runs the engine against Redis: bulwark:auth in, bulwark:detections out.

Restart-safe:
- Reads through a consumer group, so a crash re-delivers unacknowledged events.
- On start, replays the last <longest rule window> of events in replay mode
  to rebuild the sliding windows, and restores cooldowns from recent
  detections, so a restart neither misses an attack in progress nor
  repeats one it already reported.
"""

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
KNOWN_GOOD_PREFIX = "bulwark:known_good:"  # + username -> zset {src_ip: last clean success ts}
KNOWN_GOOD_TTL_S = 7 * 24 * 3600


def _ms_id(epoch_s: float) -> str:
    return f"{int(epoch_s * 1000)}-0"


class Runner:
    def __init__(self, r: redis.Redis, engine: DetectionEngine, consumer: str) -> None:
        self.r = r
        self.engine = engine
        self.consumer = consumer
        self.running = True

    # ---------- startup ----------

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
        """Rebuild windows from recent history and restore cooldowns."""
        upto = self.last_delivered()
        if upto == "0-0":
            return
        upto_s = int(upto.split("-")[0]) / 1000
        start = _ms_id(upto_s - self.engine.max_window_s)
        replayed = 0
        for entry_id, fields in self._scan(STREAM_IN, start, upto):
            self.engine.process(Event.from_json(fields["event"]), emit=False)
            replayed += 1

        restored = 0
        start = _ms_id(time.time() - self.engine.max_cooldown_s)
        for _, fields in self._scan(STREAM_OUT, start, "+"):
            d = json.loads(fields["detection"])
            self.engine.restore_cooldown(d["rule_id"], d["key_field"], d["key_value"], parse_ts(d["last_seen"]))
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

    # ---------- main loop ----------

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
            dets = self.engine.process(event)
            for det in dets:
                pipe.xadd(STREAM_OUT, {"detection": det.to_json()}, maxlen=100_000, approximate=True)
                log.info("DETECTION %s %s score=%d %s", det.rule_id, det.key_value, det.base_score, det.summary)
                published += 1
            if event.outcome == "success" and not dets and not self.engine.recently_flagged(event.src_ip, event.ts):
                # A clean login: remembered for 7 days so the scorer can tell a
                # user's own mistakes from an attack (design doc: -30 points).
                key = KNOWN_GOOD_PREFIX + event.username
                pipe.zadd(key, {event.src_ip: event.ts})
                pipe.zremrangebyscore(key, "-inf", event.ts - KNOWN_GOOD_TTL_S)
                pipe.expire(key, KNOWN_GOOD_TTL_S)
            pipe.xack(STREAM_IN, GROUP, entry_id)
        pipe.execute()
        return published

    def run(self) -> None:
        # start() also handles anything delivered before a crash but never acknowledged.
        self.start()
        log.info("engine running: %d rules, consumer %s", len(self.engine.rules), self.consumer)
        while self.running:
            self.step()

    def start(self) -> None:
        """Startup only (group, warm-up, pending); used by tests before step()."""
        self.ensure_group()
        self.warm_up()
        pending = self.r.xreadgroup(GROUP, self.consumer, {STREAM_IN: "0"}, count=10_000)
        for _, entries in pending or []:
            self.handle(entries)

    def step(self, block_ms: int = 1000) -> int:
        """Read and process one batch. Returns detections published."""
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
    runner = Runner(r, DetectionEngine(rules), consumer=os.environ.get("CONSUMER", socket.gethostname()))
    signal.signal(signal.SIGTERM, runner.stop)
    signal.signal(signal.SIGINT, runner.stop)
    runner.run()


if __name__ == "__main__":
    main()
