"""Copies the pipeline's Redis streams into the Postgres case store."""

from __future__ import annotations

import logging
import os
import signal
import time
from datetime import UTC, datetime

import psycopg
import redis

from .casestore import CaseStore, apply, migrate

log = logging.getLogger("bulwark.casestore")

# order matters: a decision's case comes from its detection, an action's from its decision
STREAMS = ["bulwark:detections", "bulwark:decisions", "bulwark:actions", "bulwark:feedback"]
HEARTBEAT_KEY = "bulwark:casestore:heartbeat"


class Sync:
    def __init__(self, r: redis.Redis, conn: psycopg.Connection) -> None:
        self.r = r
        self.conn = conn
        self.store = CaseStore(conn)
        self.running = True
        self.offsets = dict(conn.execute("SELECT stream, last_id FROM sync_offsets").fetchall())
        self.last_close = 0.0

    def step(self, block_ms: int = 0) -> int:
        done = 0
        for stream in STREAMS:
            batch = self.r.xread({stream: self.offsets.get(stream, "0")}, count=500)
            for _, entries in batch or []:
                with self.conn.transaction():
                    for entry_id, fields in entries:
                        try:
                            with self.conn.transaction():
                                apply(self.store, stream, entry_id, fields)
                        except (ValueError, KeyError, TypeError, psycopg.DataError):
                            log.exception("skipping %s %s", stream, entry_id)
                    last = entries[-1][0]
                    self.conn.execute(
                        """INSERT INTO sync_offsets (stream, last_id) VALUES (%s, %s)
                           ON CONFLICT (stream) DO UPDATE SET last_id = EXCLUDED.last_id""",
                        (stream, last),
                    )
                self.offsets[stream] = last
                done += len(entries)
        if time.time() - self.last_close > 60:
            with self.conn.transaction():
                self.store.close_stale(datetime.now(UTC))
            self.last_close = time.time()
        if not done and block_ms:
            time.sleep(block_ms / 1000)
        return done

    def run(self) -> None:
        log.info("case store sync running, offsets %s", self.offsets)
        while self.running:
            self.r.set(HEARTBEAT_KEY, str(time.time()), ex=30)
            n = self.step(block_ms=250)
            if n:
                log.info("stored %d entries", n)

    def stop(self, *_) -> None:
        self.running = False


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    r = redis.from_url(os.environ.get("REDIS_URL", "redis://redis:6379/0"), decode_responses=True)
    conn = psycopg.connect(os.environ["DATABASE_URL"], autocommit=True)
    migrate(conn)
    sync = Sync(r, conn)
    signal.signal(signal.SIGTERM, sync.stop)
    signal.signal(signal.SIGINT, sync.stop)
    sync.run()


if __name__ == "__main__":
    main()
