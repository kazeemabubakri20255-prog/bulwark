"""Fails if any of the given IPs was in a detection during the last 30 minutes.

Rules keep a cooldown per IP (up to 30 min for R2) so an attack that was just
reported is not reported again. Rerunning the detection gate inside that
window would therefore (correctly) see fewer detections.
"""

import json
import sys
from datetime import datetime

import redis

since = float(sys.argv[1])
ips = set(sys.argv[2].split(","))
r = redis.Redis(host="redis", decode_responses=True)
recent = set()
for _, f in r.xrange("bulwark:detections", min=f"{int((since - 1800) * 1000)}-0"):
    d = json.loads(f["detection"])
    if d["key_field"] == "src_ip" and d["key_value"] in ips:
        recent.add(d["key_value"])
if recent:
    print(f"These lab IPs were reported in the last 30 minutes: {sorted(recent)}")
    print("Their rule cooldowns would hide a rerun. Start clean with:  make reset && make lab")
    sys.exit(1)
