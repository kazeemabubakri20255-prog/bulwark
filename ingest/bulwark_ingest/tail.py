"""Watch AuthEvents arrive in real time:  python -m bulwark_ingest.tail

`make tail` runs this inside the ingest container.
"""

from __future__ import annotations

import argparse
import json
import os

import redis

from .sink import STREAM_EVENTS

COLOURS = {"success": "\033[32m", "failure": "\033[33m", "invalid_user": "\033[31m"}
RESET = "\033[0m"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--from-start", action="store_true", help="replay the whole stream first")
    args = parser.parse_args()

    r = redis.from_url(os.environ.get("REDIS_URL", "redis://redis:6379/0"), decode_responses=True)
    last_id = "0" if args.from_start else "$"
    print(f"tailing {STREAM_EVENTS} (Ctrl+C to stop)")
    try:
        while True:
            for _, entries in r.xread({STREAM_EVENTS: last_id}, block=5000, count=100) or []:
                for entry_id, fields in entries:
                    last_id = entry_id
                    e = json.loads(fields["event"])
                    colour = COLOURS.get(e["outcome"], "")
                    print(
                        f"{e['ts']}  {e['surface']:<3}  {e['src_ip']:<15}  "
                        f"{colour}{e['outcome']:<12}{RESET}  {e['username']}"
                    )
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
