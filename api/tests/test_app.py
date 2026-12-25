import hashlib
import hmac
import json
from datetime import UTC, datetime, timedelta

import pytest
from bulwark_api.app import Settings, create_app
from bulwark_api.casestore import ts
from conftest import DB_URL, REDIS_URL, action, decision, detection
from fastapi.testclient import TestClient


@pytest.fixture
def client(conn, rdb, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", DB_URL)
    monkeypatch.setenv("REDIS_URL", REDIS_URL)
    monkeypatch.setenv("API_TOKEN", "t0ken")
    monkeypatch.setenv("COMMAND_KEY", "cmd-key")
    monkeypatch.setenv("ALLOWLIST", "172.31.0.0/24")
    with TestClient(create_app(Settings())) as c:
        yield c


NOW = datetime.now(UTC)


def recent(seconds_ago=0.0):
    return (NOW - timedelta(seconds=seconds_ago)).isoformat().replace("+00:00", "Z")


def seed(store, ip="203.0.113.9"):
    case_id = store.add_detection(detection(ip=ip, first=recent(5), last=recent(4.6)))
    store.add_decision(decision(ip=ip), ts(recent(4.55)))
    store.add_action("a:1", action(ip=ip, at=recent(4.5)))
    return case_id


def test_case_detail_traces_block_to_reasons(client, store):
    case_id = seed(store)
    body = client.get(f"/api/cases/{case_id}").json()
    top = next(d for d in body["decisions"] if d["id"] == body["top_decision"])
    assert sum(r["points"] for r in top["reasons"]) == top["score"] == 85
    assert body["case"]["ttb_s"] == 0.5
    assert [a["type"] for a in body["actions"]] == ["block_ip"]
    assert [s["title"] for s in body["timeline"]] == [
        "First attempt",
        "R1 fired",
        "Scored 85",
        "block ip",
    ]


def test_case_detail_shows_the_decision_that_banned(client, store):
    case_id = seed(store)
    store.add_decision({**decision("DEC2"), "score": 100, "rule_id": "R3"}, ts(recent(4.4)))
    body = client.get(f"/api/cases/{case_id}").json()
    assert body["case"]["score"] == 100
    assert body["top_decision"] == "DEC1"


def test_overview_and_lists(client, store, rdb):
    seed(store)
    rdb.xadd(
        "bulwark:auth",
        {
            "event": json.dumps(
                {
                    "ts": NOW.isoformat(),
                    "surface": "ssh",
                    "src_ip": "203.0.113.9",
                    "username": "root",
                    "outcome": "failure",
                    "user_exists": True,
                }
            )
        },
    )
    o = client.get("/api/overview").json()
    assert o["kpis"] == {"blocked": 1, "review": 0, "median_ttb_s": 0.5, "attempts_per_min": 1}
    assert o["mode"] == "enforce"
    assert o["top_sources"] == [{"country": "NL", "cases": 1}]
    assert client.get("/api/events").json()[0]["username"] == "root"
    assert client.get("/api/decisions").json()[0]["key_value"] == "203.0.113.9"
    assert len(client.get("/api/cases?verdict=block").json()) == 1
    assert client.get("/api/cases?verdict=log").json() == []
    assert client.get("/api/cases/999").status_code == 404


def test_bans(client, store, rdb):
    seed(store)
    until = (datetime.now(UTC) + timedelta(minutes=58)).strftime("%Y-%m-%dT%H:%M:%SZ")
    rdb.hset(
        "bulwark:bans:active",
        mapping={"203.0.113.9": until, "198.51.100.7": "2020-01-01T00:00:00Z"},
    )
    b = client.get("/api/bans").json()
    assert [x["ip"] for x in b["bans"]] == ["203.0.113.9"]
    assert b["bans"][0]["case"]["score"] == 85
    assert b["allowlist"] == ["172.31.0.0/24"]
    assert b["breaker"]["limit"] == 30


def test_metrics(client, store):
    seed(store)
    m = client.get("/api/metrics").json()
    assert m["ttb"]["median_s"] == 0.5
    assert m["by_verdict"] == {"block": 1}
    assert m["rules"] == [{"rule_id": "R1", "n": 1}]


def test_controls_need_token(client):
    assert client.post("/api/control/mode", json={"mode": "paused"}).status_code == 401
    bad = client.post(
        "/api/control/mode", json={"mode": "off"}, headers={"Authorization": "Bearer t0ken"}
    )
    assert bad.status_code == 422


def test_control_writes_signed_command(client, rdb):
    res = client.post(
        "/api/control/unblock",
        json={"target": "203.0.113.9"},
        headers={"Authorization": "Bearer t0ken", "X-Bulwark-Actor": "kazeem"},
    )
    assert res.status_code == 202
    [(_, fields)] = rdb.xrange("bulwark:commands")
    want = hmac.new(b"cmd-key", fields["command"].encode(), hashlib.sha256).hexdigest()
    assert fields["sig"] == want
    cmd = json.loads(fields["command"])
    assert (cmd["cmd"], cmd["arg"], cmd["actor"]) == ("unblock", "203.0.113.9", "kazeem")


def test_controls_off_without_keys(conn, rdb, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", DB_URL)
    monkeypatch.setenv("REDIS_URL", REDIS_URL)
    monkeypatch.delenv("API_TOKEN", raising=False)
    monkeypatch.delenv("COMMAND_KEY", raising=False)
    with TestClient(create_app(Settings())) as c:
        res = c.post("/api/control/mode", json={"mode": "paused"})
        assert res.status_code == 503


def test_tape_groups_recent_attempts_by_source(client, store, rdb):
    seed(store)
    for _ in range(4):
        rdb.xadd(
            "bulwark:auth",
            {
                "event": json.dumps(
                    {
                        "ts": NOW.isoformat(),
                        "surface": "ssh",
                        "src_ip": "203.0.113.9",
                        "username": "root",
                        "outcome": "failure",
                        "user_exists": True,
                    }
                )
            },
        )
    rdb.xadd(
        "bulwark:auth",
        {
            "event": json.dumps(
                {
                    "ts": NOW.isoformat(),
                    "surface": "web",
                    "src_ip": "198.51.100.4",
                    "username": "bob",
                    "outcome": "success",
                    "user_exists": True,
                }
            )
        },
    )
    t = client.get("/api/tape?window_s=120").json()
    assert [s["ip"] for s in t["sources"]] == ["203.0.113.9", "198.51.100.4"]
    first = t["sources"][0]
    assert len(first["events"]) == 4 and first["verdict"] == "block"
    assert first["banned_at"] is not None and first["country"] == "NL"
    assert t["sources"][1]["case_id"] is None
