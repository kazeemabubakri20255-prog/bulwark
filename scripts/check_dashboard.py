"""Phase 5 checks against the running dashboard: python3 check_dashboard.py BASE_URL IP"""

import html
import json
import sys
import time
import urllib.error
import urllib.request

BASE, IP = sys.argv[1].rstrip("/"), sys.argv[2]
fails = []


def get(path):
    with urllib.request.urlopen(BASE + path, timeout=10) as res:
        body = res.read().decode()
        return json.loads(body) if res.headers.get_content_type() == "application/json" else body


def check(what, ok):
    print(("ok: " if ok else "FAIL: ") + what)
    if not ok:
        fails.append(what)


case = None
for _ in range(30):
    case = next((c for c in get("/api/cases") if c["key_value"] == IP and c["blocked_at"]), None)
    if case:
        break
    time.sleep(1)
check(f"the case store has a block case for {IP}", case is not None)
if not case:
    sys.exit(1)

detail = get(f"/api/cases/{case['id']}")
ban = next(a for a in detail["actions"] if a["type"] == "block_ip" and a["result"] == "applied")
top = next(d for d in detail["decisions"] if d["id"] == detail["top_decision"])
check(
    "the reasons shown are from the decision that caused the ban", top["id"] == ban["decision_id"]
)
check(
    f"reasons add up to the score ({top['score']})",
    sum(r["points"] for r in top["reasons"]) == top["score"],
)
check("that score is over the block threshold", top["score"] >= 80 and top["verdict"] == "block")
check(f"time to ban {case['ttb_s']} s is under the 15 s target", case["ttb_s"] <= 15)

page = get(f"/cases/{case['id']}")
missing = [r["reason"] for r in top["reasons"] if html.escape(r["reason"], quote=False) not in page]
check("the case page shows the IP and every reason", IP in page and not missing)
for r in missing:
    print("   missing:", r)

live = get("/api/overview")
check(
    "the live map has an arc for the case",
    any(a["case_id"] == case["id"] and a["banned"] for a in live["arcs"]),
)
print(
    f"   case #{case['id']}: score {top['score']}, ban in {case['ttb_s']} s, "
    f"{len(top['reasons'])} reasons, rules {', '.join(case['rules'])}"
)


def post(path, body, headers):
    req = urllib.request.Request(
        BASE + path,
        data=json.dumps(body).encode(),
        method="POST",
        headers={"content-type": "application/json", **headers},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as res:
            return res.status
    except urllib.error.HTTPError as e:
        return e.code


ui = {"x-bulwark-ui": "1"}
check(
    "controls refuse requests without the dashboard header",
    post("/api/control/mode", {"mode": "paused"}, {}) == 403,
)
check(
    "controls refuse cross-site requests",
    post("/api/control/mode", {"mode": "paused"}, {**ui, "origin": "http://evil.example"}) == 403,
)
check(
    "dry-run from the dashboard is accepted",
    post("/api/control/mode", {"mode": "dry-run"}, ui) == 202,
)
for _ in range(10):
    if get("/api/mode")["mode"] == "dry-run":
        break
    time.sleep(0.5)
check("the responder switched to dry-run", get("/api/mode")["mode"] == "dry-run")
post("/api/control/mode", {"mode": "enforce"}, ui)

check(
    "unblock from the dashboard is accepted",
    post("/api/control/unblock", {"target": IP}, ui) == 202,
)
done = None
for _ in range(20):
    detail = get(f"/api/cases/{case['id']}")
    done = next((a for a in detail["actions"] if a["type"] == "unblock_ip"), None)
    if done and detail["case"]["label"] == "false_positive":
        break
    time.sleep(0.5)
check(
    "the unblock is in the case's audit trail, by the dashboard",
    bool(done) and done["actor"] == "dashboard" and done["result"] == "applied",
)
check("the case is marked a false positive", detail["case"]["label"] == "false_positive")
check(f"{IP} is gone from the active bans", all(b["ip"] != IP for b in get("/api/bans")["bans"]))
for _ in range(10):
    if get("/api/mode")["mode"] == "enforce":
        break
    time.sleep(0.5)
check("mode is back to enforce", get("/api/mode")["mode"] == "enforce")

sys.exit(1 if fails else 0)
