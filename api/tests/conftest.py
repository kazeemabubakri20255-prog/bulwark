import json
import os

import psycopg
import pytest
import redis
from bulwark_api.casestore import CaseStore, migrate

DB_URL = os.environ.get("BULWARK_TEST_DATABASE")
REDIS_URL = os.environ.get("BULWARK_TEST_REDIS")


@pytest.fixture
def conn():
    if not DB_URL:
        pytest.skip("BULWARK_TEST_DATABASE not set")
    c = psycopg.connect(DB_URL, autocommit=True)
    c.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public")
    migrate(c)
    yield c
    c.close()


@pytest.fixture
def store(conn):
    return CaseStore(conn)


@pytest.fixture
def rdb():
    if not REDIS_URL:
        pytest.skip("BULWARK_TEST_REDIS not set")
    r = redis.from_url(REDIS_URL, decode_responses=True)
    r.flushdb()
    yield r
    r.flushdb()


def detection(
    det_id="DET1",
    rule="R1",
    ip="203.0.113.9",
    first="2027-01-15T08:00:00Z",
    last="2027-01-15T08:00:00.400Z",
    base=40,
):
    return {
        "detection_id": det_id,
        "rule_id": rule,
        "rule_name": "fast-bruteforce",
        "attack": "brute_force",
        "base_score": base,
        "key_field": "src_ip",
        "key_value": ip,
        "window_s": 60,
        "first_seen": first,
        "last_seen": last,
        "matched": 10,
        "usernames": ["root", "admin"],
        "src_ips": [ip],
        "surfaces": ["ssh"],
        "summary": f"{rule} fast-bruteforce: 10 failures in 60s from {ip}",
    }


def decision(dec_id="DEC1", det_id="DET1", ip="203.0.113.9", score=85, verdict="block"):
    return {
        "decision_id": dec_id,
        "detection_id": det_id,
        "rule_id": "R1",
        "rule_name": "fast-bruteforce",
        "key_field": "src_ip",
        "key_value": ip,
        "base_score": 40,
        "score": score,
        "verdict": verdict,
        "actions": [{"type": "block_ip", "target": ip}, {"type": "notify", "target": verdict}],
        "reasons": [
            {"points": 40, "reason": "R1 fired"},
            {"points": 25, "reason": "abuse 85%"},
            {"points": 10, "reason": "hosting"},
            {"points": 10, "reason": "root"},
        ],
        "intel": {
            "ip": ip,
            "scope": "public",
            "country": "NL",
            "as_org": "LabHost VPS",
            "asn": 64500,
            "abuse_confidence": 85,
        },
        "summary": f"{verdict} {ip} score {score}",
        "scorer_version": "0.3.0",
    }


def action(
    type_="block_ip",
    ip="203.0.113.9",
    result="applied",
    actor="auto",
    dec_id="DEC1",
    at="2027-01-15T08:00:00.500Z",
):
    return {
        "at": at,
        "decision_id": dec_id,
        "type": type_,
        "target": ip,
        "ttl_s": 3600,
        "result": result,
        "detail": "banned for 1h (ban #1)",
        "actor": actor,
    }


def as_fields(kind, body):
    return {kind: json.dumps(body)}
