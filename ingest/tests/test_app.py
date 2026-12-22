import json

import pytest
from fastapi.testclient import TestClient

from bulwark_ingest.app import create_app, split_body
from bulwark_ingest.sink import MemorySink

GOOD = {
    "ts": "2026-12-22T10:00:00.123Z",
    "surface": "ssh",
    "src_ip": "172.30.0.10",
    "src_port": 40000,
    "username": "root",
    "user_exists": True,
    "outcome": "failure",
    "method": "password",
    "target_host": "target-ssh",
}


@pytest.fixture
def setup():
    sink = MemorySink()
    app = create_app(sink=sink, token="t0ken")
    with TestClient(app) as client:
        yield client, sink


def post(client, lines, token="t0ken"):
    body = "\n".join(json.dumps(x) if isinstance(x, dict) else x for x in lines)
    return client.post("/v1/events", content=body, headers={"Authorization": f"Bearer {token}"})


def test_valid_event_is_stamped_and_published(setup):
    client, sink = setup
    r = post(client, [GOOD])
    assert r.status_code == 200
    assert r.json() == {"accepted": 1, "rejected": 0}
    event = json.loads(sink.events[0])
    assert len(event["event_id"]) == 26
    assert event["ts"] == "2026-12-22T10:00:00.123Z"


def test_bad_lines_go_to_dead_letter_not_lost(setup):
    client, sink = setup
    bad_outcome = {**GOOD, "outcome": "maybe"}
    r = post(client, [GOOD, bad_outcome, "not json at all"])
    assert r.json() == {"accepted": 1, "rejected": 2}
    assert len(sink.events) == 1
    assert len(sink.dead) == 2


def test_unknown_fields_are_rejected(setup):
    client, sink = setup
    r = post(client, [{**GOOD, "password": "hunter2"}])
    assert r.json()["rejected"] == 1
    assert sink.events == []


def test_naive_timestamp_rejected(setup):
    client, _ = setup
    r = post(client, [{**GOOD, "ts": "2026-12-22T10:00:00"}])
    assert r.json()["rejected"] == 1


def test_bad_ip_rejected_and_ipv6_normalised(setup):
    client, sink = setup
    r = post(client, [{**GOOD, "src_ip": "999.1.1.1"}, {**GOOD, "src_ip": "2001:DB8:0:0::1"}])
    assert r.json() == {"accepted": 1, "rejected": 1}
    assert json.loads(sink.events[0])["src_ip"] == "2001:db8::1"


def test_token_required(setup):
    client, _ = setup
    assert post(client, [GOOD], token="wrong").status_code == 401
    assert client.post("/v1/events", content=json.dumps(GOOD)).status_code == 401


def test_stats_counts_by_surface(setup):
    client, _ = setup
    post(client, [GOOD, {**GOOD, "surface": "api", "target_host": "target-web"}])
    stats = client.get("/v1/stats", headers={"Authorization": "Bearer t0ken"}).json()
    assert stats["accepted"] == 2
    assert stats["by_surface"] == {"ssh": 1, "api": 1}


def test_split_body_accepts_array_and_ndjson():
    assert len(split_body(json.dumps([GOOD, GOOD]).encode())) == 2
    assert len(split_body(b'{"a":1}\n\n{"b":2}\n')) == 2
    assert split_body(b"   ") == []


def test_storage_failure_returns_503():
    class Broken(MemorySink):
        async def publish(self, events):
            raise ConnectionError("redis down")

    with TestClient(create_app(sink=Broken(), token="")) as client:
        r = client.post("/v1/events", content=json.dumps(GOOD))
        assert r.status_code == 503
