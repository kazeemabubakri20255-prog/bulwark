import json
from pathlib import Path

import jsonschema
import pytest
from app import main
from fastapi.testclient import TestClient

SCHEMA = json.loads(
    (Path(__file__).resolve().parents[3] / "schemas" / "auth_event.schema.json").read_text()
)


@pytest.fixture
def client():
    main.LOG_PATH.unlink(missing_ok=True)
    with TestClient(main.app, client=("203.0.113.7", 50000)) as c:
        yield c


def logged():
    return [json.loads(line) for line in main.LOG_PATH.read_text().splitlines()]


def test_web_login_outcomes_are_logged(client):
    assert client.post("/login", data={"username": "alice", "password": "nope"}).status_code == 401
    assert client.post("/login", data={"username": "ghost", "password": "x"}).status_code == 401
    assert (
        client.post("/login", data={"username": "alice", "password": "Sunflower-42"}).status_code
        == 200
    )
    outcomes = [(e["username"], e["outcome"], e["user_exists"]) for e in logged()]
    assert outcomes == [
        ("alice", "failure", True),
        ("ghost", "invalid_user", False),
        ("alice", "success", True),
    ]


def test_api_token_flow(client):
    bad = client.post("/api/v1/auth/token", json={"username": "bob", "password": "x"})
    good = client.post("/api/v1/auth/token", json={"username": "bob", "password": "Riverbank-17"})
    assert bad.status_code == 401
    assert good.status_code == 200 and good.json()["token_type"] == "bearer"
    assert [e["surface"] for e in logged()] == ["api", "api"]


def test_every_log_line_matches_the_schema(client):
    client.post("/login", data={"username": "alice", "password": "x"})
    client.post("/api/v1/auth/token", json={"username": "zed", "password": "x"})
    for event in logged():
        jsonschema.validate(event, SCHEMA)


def test_password_never_logged(client):
    client.post("/login", data={"username": "alice", "password": "S3cret-Value"})
    assert "S3cret-Value" not in main.LOG_PATH.read_text()


def test_real_ip_header_ignored_from_untrusted_peer(client):
    client.post("/login", data={"username": "a", "password": "b"}, headers={"X-Real-IP": "1.2.3.4"})
    assert logged()[0]["src_ip"] == "203.0.113.7"


def test_real_ip_header_used_from_trusted_proxy():
    main.LOG_PATH.unlink(missing_ok=True)
    with TestClient(main.app, client=("10.9.9.9", 1)) as c:
        c.post(
            "/login",
            data={"username": "a", "password": "b"},
            headers={"X-Real-IP": "198.51.100.4", "X-Real-Port": "4444"},
        )
    event = logged()[0]
    assert (event["src_ip"], event["src_port"]) == ("198.51.100.4", 4444)


def test_garbage_real_ip_from_proxy_falls_back_to_peer():
    main.LOG_PATH.unlink(missing_ok=True)
    with TestClient(main.app, client=("10.9.9.9", 1)) as c:
        c.post(
            "/login", data={"username": "a", "password": "b"}, headers={"X-Real-IP": "not-an-ip"}
        )
    assert logged()[0]["src_ip"] == "10.9.9.9"


def test_username_is_escaped_on_success_page():
    main.USERS["<b>x</b>"] = main._hash("pw")
    with TestClient(main.app) as c:
        r = c.post("/login", data={"username": "<b>x</b>", "password": "pw"})
    assert "<b>x</b>" not in r.text and "&lt;b&gt;" in r.text


def test_extra_users_for_office_and_stuffing_scenarios():
    assert main.extra_users(3) == "user01:Office-01!,user02:Office-02!,user03:Office-03!"
    assert main.extra_users(0) == ""


ADMIN = {"Authorization": "Bearer admin-test-token"}


def test_locked_account_cannot_log_in_until_unlocked(client):
    assert client.post("/admin/lock", json={"username": "alice"}, headers=ADMIN).status_code == 200
    r = client.post("/login", data={"username": "alice", "password": "Sunflower-42"})
    assert r.status_code == 401
    assert logged()[-1]["outcome"] == "failure"
    client.post("/admin/unlock", json={"username": "alice"}, headers=ADMIN)
    assert (
        client.post("/login", data={"username": "alice", "password": "Sunflower-42"}).status_code
        == 200
    )


def test_admin_endpoints_need_the_token(client):
    for headers in ({}, {"Authorization": "Bearer wrong"}):
        assert (
            client.post("/admin/lock", json={"username": "bob"}, headers=headers).status_code == 401
        )
    assert "bob" not in main.LOCKED
