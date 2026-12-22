"""Phase 2 gate checks, run inside the ingest container by detect_smoke.sh.

Args: <since_epoch_s> S1=<ip> S3=<ip,ip,...> S4=<ip> S5=<ip> S6=<ip> S7=<ip>
"""

from __future__ import annotations

import json
import sys
from datetime import datetime

import redis

ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
TTD_LIMIT_S = 10.0

# scenario -> rules that must fire on that scenario's source IP
MUST_BY_IP = {
    "S1": {"R1", "R2", "R3", "R7"},
    "S4": {"R5"},
    "S5": {"R1", "R6"},
}
BENIGN = ("S6", "S7")


def ts(value: str) -> float:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def ulid_s(u: str) -> float:
    ms = 0
    for c in u[:10]:
        ms = ms * 32 + ALPHABET.index(c)
    return ms / 1000


def main() -> int:
    since = float(sys.argv[1])
    roles = dict(arg.split("=", 1) for arg in sys.argv[2:])
    ips = {k: v.split(",") for k, v in roles.items()}
    r = redis.Redis(host="redis", decode_responses=True)

    dets = [json.loads(f["detection"]) for _, f in r.xrange("bulwark:detections")]
    dets = [d for d in dets if ts(d["last_seen"]) >= since]
    events = [json.loads(f["event"]) for _, f in r.xrange("bulwark:auth")]
    events = [e for e in events if ts(e["ts"]) >= since]

    def first_event(ip_list):
        times = [ts(e["ts"]) for e in events if e["src_ip"] in ip_list]
        return min(times) if times else None

    failures: list[str] = []
    print(f"\n{'scenario':<9}{'source':<34}{'rules fired':<24}{'time to detect':>14}")

    def report(name, src, got, first_ts, first_det):
        ttd = f"{first_det - first_ts:.1f}s" if (first_ts and first_det) else "-"
        print(f"{name:<9}{src:<34}{', '.join(sorted(got)) or 'none':<24}{ttd:>14}")
        return (first_det - first_ts) if (first_ts and first_det) else None

    for name, must in MUST_BY_IP.items():
        ip = ips[name][0]
        mine = [d for d in dets if d["key_field"] == "src_ip" and d["key_value"] == ip]
        got = {d["rule_id"] for d in mine}
        first_det = min((ulid_s(d["detection_id"]) for d in mine), default=None)
        ttd = report(name, ip, got, first_event([ip]), first_det)
        if not must <= got:
            failures.append(f"{name}: expected {sorted(must)}, missing {sorted(must - got)}")
        if ttd is not None and ttd > TTD_LIMIT_S:
            failures.append(f"{name}: time to detect {ttd:.1f}s is over {TTD_LIMIT_S}s")

    carol = [d for d in dets if d["key_field"] == "username" and d["key_value"] == "carol"]
    got = {d["rule_id"] for d in carol}
    s3_ips = ips["S3"]
    first_det = min((ulid_s(d["detection_id"]) for d in carol), default=None)
    ttd = report("S3", f"{len(s3_ips)} IPs -> user carol", got, first_event(s3_ips), first_det)
    if "R4" not in got:
        failures.append("S3: R4 did not fire for carol")
    if any(d["key_field"] == "src_ip" and d["key_value"] in s3_ips for d in dets):
        failures.append(
            "S3: a single distributed IP was flagged on its own (3 tries each should not be)"
        )
    if ttd is not None and ttd > TTD_LIMIT_S:
        failures.append(f"S3: time to detect {ttd:.1f}s is over {TTD_LIMIT_S}s")

    for name in BENIGN:
        ip = ips[name][0]
        mine = [d for d in dets if d["key_field"] == "src_ip" and d["key_value"] == ip]
        got = {d["rule_id"] for d in mine}
        report(name, f"{ip} (normal users)", got, None, None)
        if got:
            failures.append(f"{name}: normal users fired {sorted(got)}")

    benign_users = {"bob"} | {f"user{n:02d}" for n in range(1, 21)}
    noisy = {
        d["key_value"]
        for d in dets
        if d["key_field"] == "username" and d["key_value"] in benign_users
    }
    if noisy:
        failures.append(f"account-level detections on normal users: {sorted(noisy)}")

    print(f"\ndetections in this run: {len(dets)}")
    if failures:
        print("\nFAIL")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("\nPASS: every attack scenario detected, normal users untouched")
    return 0


if __name__ == "__main__":
    sys.exit(main())
