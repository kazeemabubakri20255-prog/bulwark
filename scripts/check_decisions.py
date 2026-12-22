"""Phase 3 gate checks, run inside the ingest container by detect_smoke.sh.

Same arguments as check_detections.py. Checks the scorer's verdicts:
attacks from the (simulated) VPS network are blocked with written reasons,
the login after an attack also locks the account, a distributed attack goes
to a human, and normal users get no decision at all.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime

import redis

ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
TIME_TO_BLOCK_LIMIT_S = 15.0


def ts(v: str) -> float:
    return datetime.fromisoformat(v.replace("Z", "+00:00")).timestamp()


def ulid_s(u: str) -> float:
    ms = 0
    for c in u[:10]:
        ms = ms * 32 + ALPHABET.index(c)
    return ms / 1000


def main() -> int:
    since = float(sys.argv[1])
    ips = {k: v.split(",") for k, v in (a.split("=", 1) for a in sys.argv[2:])}
    r = redis.Redis(host="redis", decode_responses=True)
    decs = [
        json.loads(f["decision"])
        for _, f in r.xrange("bulwark:decisions", min=f"{int(since * 1000)}-0")
    ]
    events = [
        json.loads(f["event"]) for _, f in r.xrange("bulwark:auth", min=f"{int(since * 1000)}-0")
    ]

    def first_event(ip):
        t = [ts(e["ts"]) for e in events if e["src_ip"] == ip]
        return min(t) if t else None

    failures: list[str] = []
    print(f"\n{'scenario':<9}{'verdict':<10}{'top score':>9}  {'actions':<44}{'time to block':>13}")

    def show(name, mine):
        if not mine:
            print(f"{name:<9}{'none':<10}{'-':>9}")
            return
        top = max(mine, key=lambda d: d["score"])
        verdicts = {d["verdict"] for d in mine}
        verdict = (
            "block"
            if "block" in verdicts
            else ("escalate" if "escalate" in verdicts else top["verdict"])
        )
        acts = sorted(
            {
                f"{a['type']}" + (f"({a['target']})" if a["type"] == "lock_account" else "")
                for d in mine
                for a in d["actions"]
            }
        )
        blocks = [ulid_s(d["decision_id"]) for d in mine if d["verdict"] == "block"]
        fe = first_event(mine[0]["key_value"]) if mine[0]["key_field"] == "src_ip" else None
        ttb = f"{min(blocks) - fe:.1f}s" if blocks and fe else "-"
        print(f"{name:<9}{verdict:<10}{top['score']:>9}  {', '.join(acts):<44}{ttb:>13}")
        first_block = min(
            (d for d in mine if d["verdict"] == "block"),
            key=lambda d: d["decision_id"],
            default=top,
        )
        return verdict, acts, (min(blocks) - fe) if blocks and fe else None, first_block

    tops = {}
    for name in ("S1", "S4", "S5"):
        mine = [d for d in decs if d["key_field"] == "src_ip" and d["key_value"] == ips[name][0]]
        res = show(name, mine)
        if not res:
            failures.append(f"{name}: no decision")
            continue
        verdict, acts, ttb, top = res
        tops[name] = top
        if verdict != "block":
            failures.append(f"{name}: expected block, got {verdict}")
        if ttb is not None and ttb > TIME_TO_BLOCK_LIMIT_S:
            failures.append(f"{name}: time to block {ttb:.1f}s is over {TIME_TO_BLOCK_LIMIT_S}s")
        if name == "S5" and "lock_account(alice)" not in acts:
            failures.append("S5: login after the attack did not lock alice's account")

    carol = [d for d in decs if d["key_field"] == "username" and d["key_value"] == "carol"]
    res = show("S3", carol)
    if not res or res[0] != "escalate":
        failures.append("S3: distributed attack on carol should be escalated to a human")
    if any(d["key_field"] == "src_ip" and d["key_value"] in ips["S3"] for d in decs):
        failures.append("S3: a single distributed IP got its own decision")

    for name in ("S6", "S7"):
        mine = [d for d in decs if d["key_field"] == "src_ip" and d["key_value"] == ips[name][0]]
        show(name, mine)
        if mine:
            failures.append(f"{name}: normal users got decisions {[d['verdict'] for d in mine]}")

    if "S1" in tops:
        t = tops["S1"]
        print(f"\nwhy S1 was first blocked ({t['summary']}):")
        for x in t["reasons"]:
            print(f"  {x['points']:+4d}  {x['reason']}")
        if sum(x["points"] for x in t["reasons"]) != t["score"] and t["score"] not in (0, 100):
            failures.append("S1: reasons do not add up to the score")

    if failures:
        print("\nFAIL")
        for f in failures:
            print(f"  - {f}")
        return 1
    print(
        "\nPASS: attacks blocked with reasons, distributed attack escalated, normal users untouched"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
