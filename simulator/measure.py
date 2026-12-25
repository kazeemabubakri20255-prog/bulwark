"""Runs inside the lab (api container): reads the pipeline's streams and scores each scenario.

stdin: {"since": epoch_s, "scenarios": [{"id", "kind", "expected", "fast", "ips"}]}
stdout: JSON results
"""

import json
import os
import sys
from datetime import datetime

import redis

RANK = {"ignore": 0, "log": 1, "escalate": 2, "block": 3}


def ts(value: str) -> float:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def stream(r, name: str, field: str, since_ms: int) -> list[tuple[float, dict]]:
    out = []
    for entry_id, fields in r.xrange(name, min=f"{since_ms}-0", max="+"):
        out.append((int(entry_id.split("-")[0]) / 1000, json.loads(fields[field])))
    return out


def judge(sc: dict, verdict: str, locked: bool, blocks: int) -> bool:
    exp = sc["expected"]
    if sc["kind"] == "benign":
        if "never block" in exp:
            return blocks == 0 and verdict != "block"
        return blocks == 0 and verdict in ("none", "ignore", "log")
    if exp == "block":
        return verdict == "block" and blocks > 0
    if exp == "block or escalate":
        return verdict in ("block", "escalate")
    if exp == "escalate":
        return verdict in ("escalate", "block")
    if exp.startswith("block, lock"):
        return verdict == "block" and blocks > 0 and locked
    return False


def main() -> None:
    spec = json.load(sys.stdin)
    r = redis.from_url(os.environ.get("REDIS_URL", "redis://redis:6379/0"), decode_responses=True)
    since_ms = int(spec["since"] * 1000)
    events = stream(r, "bulwark:auth", "event", since_ms)
    detections = stream(r, "bulwark:detections", "detection", since_ms)
    decisions = stream(r, "bulwark:decisions", "decision", since_ms)
    actions = stream(r, "bulwark:actions", "action", since_ms)

    results = []
    for sc in spec["scenarios"]:
        ips = set(sc["ips"])
        evs = sorted(ts(e["ts"]) for _, e in events if e["src_ip"] in ips)
        first = evs[0] if evs else None
        dets = [
            (at, d)
            for at, d in detections
            if d["key_value"] in ips
            or (d["key_field"] != "src_ip" and ips & set(d.get("src_ips", [])))
        ]
        det_ids = {d["detection_id"] for _, d in dets}
        decs = [d for _, d in decisions if d["detection_id"] in det_ids]
        dec_ids = {d["decision_id"] for d in decs}
        blocks = sorted(
            ts(a["at"])
            for _, a in actions
            if a["type"] == "block_ip" and a["result"] == "applied" and a["target"] in ips
        )
        locked = any(
            a["type"] == "lock_account"
            and a["result"] == "applied"
            and a.get("decision_id") in dec_ids
            for _, a in actions
        )
        verdict = max((d["verdict"] for d in decs), key=lambda v: RANK.get(v, 0), default="none")
        first_det = min(dets, key=lambda x: x[0], default=None)
        res = {
            "id": sc["id"],
            "kind": sc["kind"],
            "expected": sc["expected"],
            "ips": sorted(ips),
            "events": len(evs),
            "detected": bool(dets),
            "rules": sorted({d["rule_id"] for _, d in dets}),
            "verdict": verdict,
            "top_score": max((d["score"] for d in decs), default=None),
            "countries": sorted(
                {d["intel"].get("country") for d in decs if d.get("intel", {}).get("country")}
            ),
            "account_locked": locked,
            "auto_blocks": len(blocks),
            "ttd_first_event_s": round(first_det[0] - first, 2) if first_det and first else None,
            "ttd_qualifying_event_s": (
                round(first_det[0] - ts(first_det[1]["last_seen"]), 2) if first_det else None
            ),
            "ttb_s": round(blocks[0] - first, 2) if blocks and first else None,
            "attempts_before_block": sum(1 for t in evs if t < blocks[0]) if blocks else None,
        }
        res["pass"] = judge(sc, verdict, locked, len(blocks))
        results.append(res)
    json.dump(results, sys.stdout)


if __name__ == "__main__":
    main()
