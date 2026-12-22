"""Watch decisions live, with their reasons:  python -m bulwark_scorer.tail   (make decisions)"""

from __future__ import annotations

import argparse
import json
import os

import redis

from .runner import STREAM_OUT

COLOUR = {"block": "\033[1;31m", "escalate": "\033[1;33m", "log": "\033[2m", "ignore": "\033[2m"}
RESET = "\033[0m"


def render(d: dict) -> str:
    lines = [f"{COLOUR.get(d['verdict'], '')}{d['summary']}{RESET}"]
    for r in d["reasons"]:
        sign = "+" if r["points"] >= 0 else ""
        lines.append(f"    {sign}{r['points']:>3}  {r['reason']}")
    acts = ", ".join(f"{a['type']}({a['target']})" for a in d["actions"]) or "none"
    lines.append(f"    actions: {acts}")
    return "\n".join(lines)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--from-start", action="store_true")
    args = p.parse_args()
    r = redis.from_url(os.environ.get("REDIS_URL", "redis://redis:6379/0"), decode_responses=True)
    last = "0" if args.from_start else "$"
    print(f"tailing {STREAM_OUT} (Ctrl+C to stop)")
    try:
        while True:
            for _, entries in r.xread({STREAM_OUT: last}, block=5000, count=50) or []:
                for entry_id, fields in entries:
                    last = entry_id
                    print(render(json.loads(fields["decision"])) + "\n")
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
