"""Phase 1 gate checks, run inside the ingest container by scripts/smoke.sh.

Reads every AuthEvent written since the smoke test started and checks that
each surface produced the outcomes it should, from the attacker's real IP,
quickly, and that nothing was lost while the collector was down.

Usage: python - <since_epoch_seconds> <attacker_ip> < check_stream.py
"""

from __future__ import annotations

import json
import os
import statistics
import sys
from datetime import datetime

import redis

ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
EXPECTED = {
    "ssh": {"failure", "invalid_user", "success"},
    "web": {"failure", "success"},
    "api": {"failure", "invalid_user", "success"},
}
LATENCY_P95_LIMIT_S = 2.0
RESILIENCE_PREFIX = "resilience-"
RESILIENCE_COUNT = int(os.environ.get("RESILIENCE_COUNT", "3"))


def ulid_seconds(ulid: str) -> float:
    ms = 0
    for ch in ulid[:10]:
        ms = ms * 32 + ALPHABET.index(ch)
    return ms / 1000


def main() -> int:
    since = float(sys.argv[1])
    attacker_ip = sys.argv[2]
    r = redis.from_url(os.environ.get("REDIS_URL", "redis://redis:6379/0"), decode_responses=True)

    events = []
    for _, fields in r.xrange("bulwark:auth"):
        e = json.loads(fields["event"])
        ts = datetime.fromisoformat(e["ts"].replace("Z", "+00:00")).timestamp()
        if ts >= since:
            e["_ts"] = ts
            events.append(e)

    failures: list[str] = []
    print(f"\n{'surface':<8}{'events':>8}  outcomes seen")
    for surface, wanted in EXPECTED.items():
        mine = [e for e in events if e["surface"] == surface]
        seen = {e["outcome"] for e in mine}
        print(f"{surface:<8}{len(mine):>8}  {', '.join(sorted(seen)) or '-'}")
        missing = wanted - seen
        if missing:
            failures.append(f"{surface}: missing outcomes {sorted(missing)}")

    wrong_ip = {e["src_ip"] for e in events if e["src_ip"] != attacker_ip}
    if wrong_ip:
        failures.append(
            f"events with unexpected source IPs {sorted(wrong_ip)} (want {attacker_ip})"
        )

    live = [e for e in events if not e["username"].startswith(RESILIENCE_PREFIX)]
    if live:
        lat = sorted(ulid_seconds(e["event_id"]) - e["_ts"] for e in live)
        p95 = lat[max(0, int(len(lat) * 0.95) - 1)]
        print(
            f"\nlog line -> stored: median {statistics.median(lat):.2f}s, p95 {p95:.2f}s, max {lat[-1]:.2f}s"
        )
        if p95 > LATENCY_P95_LIMIT_S:
            failures.append(f"p95 latency {p95:.2f}s is over {LATENCY_P95_LIMIT_S}s")

    resilience = [e for e in events if e["username"].startswith(RESILIENCE_PREFIX)]
    print(
        f"sent while collector was down: {len(resilience)}/{RESILIENCE_COUNT} arrived after restart"
    )
    if len(resilience) != RESILIENCE_COUNT:
        failures.append(f"resilience: {len(resilience)} of {RESILIENCE_COUNT} events arrived")

    dead = r.xlen("bulwark:deadletter")
    print(f"dead-lettered events: {dead}")
    if dead:
        failures.append(f"{dead} events failed schema validation")

    if failures:
        print("\nFAIL")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("\nPASS: every surface emits valid AuthEvents")
    return 0


if __name__ == "__main__":
    sys.exit(main())
