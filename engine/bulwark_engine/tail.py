"""Watch detections live:  python -m bulwark_engine.tail   (make detections)"""

from __future__ import annotations

import argparse
import json
import os

import redis

from .runner import STREAM_OUT

BOLD, RED, YELLOW, RESET = "\033[1m", "\033[31m", "\033[33m", "\033[0m"


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--from-start", action="store_true", help="show past detections first")
    args = p.parse_args()
    r = redis.from_url(os.environ.get("REDIS_URL", "redis://redis:6379/0"), decode_responses=True)
    last = "0" if args.from_start else "$"
    print(f"tailing {STREAM_OUT} (Ctrl+C to stop)")
    try:
        while True:
            for _, entries in r.xread({STREAM_OUT: last}, block=5000, count=100) or []:
                for entry_id, fields in entries:
                    last = entry_id
                    d = json.loads(fields["detection"])
                    colour = RED if d["base_score"] >= 45 else YELLOW
                    print(
                        f"{d['last_seen']}  {BOLD}{d['rule_id']:<3}{RESET} {colour}{d['rule_name']:<22}{RESET} "
                        f"{d['key_field']}={d['key_value']:<16} base={d['base_score']:<3} {d['summary']}"
                    )
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
