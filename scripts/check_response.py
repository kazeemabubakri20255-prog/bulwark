"""Phase 4 audit checks, run inside the ingest container by respond_smoke.sh.

Args: <since> <banned_ip> <paused_ip> <alerts_before>
"""

import json
import sys
import urllib.request
from datetime import datetime

import redis

TIME_TO_BAN_LIMIT_S = 15.0


def ts(v: str) -> float:
    return datetime.fromisoformat(v.replace("Z", "+00:00")).timestamp()


since, banned_ip, paused_ip, alerts_before = (
    float(sys.argv[1]),
    sys.argv[2],
    sys.argv[3],
    int(sys.argv[4]),
)
r = redis.Redis(host="redis", decode_responses=True)
start = f"{int(since * 1000)}-0"
actions = [json.loads(f["action"]) for _, f in r.xrange("bulwark:actions", min=start)]
events = [json.loads(f["event"]) for _, f in r.xrange("bulwark:auth", min=start)]
fails = []

bans = [
    a
    for a in actions
    if a["type"] == "block_ip" and a["target"] == banned_ip and a["result"] == "applied"
]
dupes = [
    a
    for a in actions
    if a["type"] == "block_ip" and a["target"] == banned_ip and a["result"] == "skipped"
]
first = min((ts(e["ts"]) for e in events if e["src_ip"] == banned_ip), default=None)
if len(bans) != 1:
    fails.append(f"expected exactly 1 applied ban for {banned_ip}, got {len(bans)}")
else:
    ttb = ts(bans[0]["at"]) - first
    print(
        f"time to ban (first attempt -> nftables): {ttb:.1f}s, ban length {bans[0]['ttl_s']}s, "
        f"{len(dupes)} more decisions for the same attack skipped"
    )
    if ttb > TIME_TO_BAN_LIMIT_S:
        fails.append(f"time to ban {ttb:.1f}s is over {TIME_TO_BAN_LIMIT_S}s")
    if bans[0]["ttl_s"] != 3600:
        fails.append(f"first ban should be 1h, got {bans[0]['ttl_s']}s")

locks = [
    a
    for a in actions
    if a["type"] == "lock_account" and a["target"] == "user05" and a["result"] == "applied"
]
if not locks:
    fails.append("no applied lock_account for user05")
unblocks = [a for a in actions if a["type"] == "unblock_ip" and a["target"] == banned_ip]
if not unblocks or unblocks[-1]["actor"] != "respond-smoke":
    fails.append("unblock not recorded with the person who ran it")
if not any(f["ip"] == banned_ip for _, f in r.xrange("bulwark:feedback", min=start)):
    fails.append("unblock was not recorded as a false positive")
paused = [a for a in actions if a["type"] == "block_ip" and a["target"] == paused_ip]
if not paused or any(a["result"] != "skipped" for a in paused):
    fails.append(
        f"paused responder should have skipped {paused_ip}, got {[a['result'] for a in paused]}"
    )

alerts = json.load(urllib.request.urlopen("http://notify-sink:8080/requests"))[alerts_before:]
titles = [a["title"] for a in alerts]
print(f"alerts sent: {len(titles)}")
for t in titles:
    print(f"  {t}")
want = [f"Blocked {banned_ip}", "Review username=user05", f"[paused] Blocked {paused_ip}"]
for w in want:
    if not any(t.startswith(w) for t in titles):
        fails.append(f"no alert starting with {w!r}")
if sum(t.startswith(f"Blocked {banned_ip}") for t in titles) != 1:
    fails.append("the banned IP should produce exactly one block alert")

if fails:
    print("\nFAIL")
    for f in fails:
        print(f"  - {f}")
    sys.exit(1)
print("audit trail and alerts ok")
