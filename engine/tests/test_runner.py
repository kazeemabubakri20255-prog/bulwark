# needs BULWARK_TEST_REDIS, e.g. redis://localhost:6379/15

import json
import os

import pytest
from bulwark_engine.engine import DetectionEngine
from bulwark_engine.rules import load_rules
from bulwark_engine.runner import GROUP, STREAM_IN, STREAM_OUT, Runner
from helpers import RULES_DIR, T0, ev

URL = os.environ.get("BULWARK_TEST_REDIS")
pytestmark = pytest.mark.skipif(not URL, reason="set BULWARK_TEST_REDIS to run")


@pytest.fixture
def r():
    import redis

    conn = redis.from_url(URL, decode_responses=True)
    conn.flushdb()
    yield conn
    conn.flushdb()


def push(r, events):
    for e in events:
        r.xadd(
            STREAM_IN,
            {
                "event": json.dumps(
                    {
                        "event_id": e.event_id,
                        "ts": _iso(e.ts),
                        "surface": e.surface,
                        "src_ip": e.src_ip,
                        "username": e.username,
                        "user_exists": e.user_exists,
                        "outcome": e.outcome,
                        "method": "password",
                        "target_host": e.target_host,
                    }
                )
            },
        )


def _iso(ts):
    from bulwark_engine.detection import iso

    return iso(ts)


def new_runner(r, name="t1"):
    runner = Runner(r, DetectionEngine(load_rules(RULES_DIR)), consumer=name)
    runner.start()
    return runner


def detections(r):
    return [json.loads(f["detection"]) for _, f in r.xrange(STREAM_OUT)]


def drain(runner):
    while runner.step(block_ms=50):
        pass
    runner.step(block_ms=50)


def test_events_in_detections_out(r):
    push(r, [ev(i * 0.5) for i in range(10)])
    runner = new_runner(r)
    drain(runner)
    assert [d["rule_id"] for d in detections(r)] == ["R1"]
    assert r.xpending(STREAM_IN, GROUP)["pending"] == 0  # everything acknowledged


def test_restart_rebuilds_windows(r):
    push(r, [ev(i * 0.5) for i in range(9)])
    drain(new_runner(r, "a"))  # 9 failures: nothing yet
    assert detections(r) == []
    runner = new_runner(r, "b")  # "restart": a fresh engine with empty memory
    push(r, [ev(5)])  # the 10th failure
    drain(runner)
    assert [d["rule_id"] for d in detections(r)] == ["R1"]


def test_restart_does_not_repeat_a_detection(r):
    push(r, [ev(i * 0.5) for i in range(10)])
    drain(new_runner(r, "a"))
    assert len(detections(r)) == 1
    runner = new_runner(r, "b")
    push(r, [ev(6 + i * 0.5) for i in range(10)])  # attack continues, inside the cooldown
    drain(runner)
    assert len(detections(r)) == 1


def test_clean_login_is_remembered_but_not_one_after_an_attack(r):
    from bulwark_engine.runner import KNOWN_GOOD_PREFIX

    push(r, [ev(0, ip="100.64.1.5", user="bob", outcome="success")])  # ordinary login
    push(r, [ev(i * 0.5, ip="203.0.113.9", user="alice") for i in range(12)])
    push(r, [ev(8, ip="203.0.113.9", user="alice", outcome="success")])  # right after an attack
    drain(new_runner(r))
    assert r.zscore(KNOWN_GOOD_PREFIX + "bob", "100.64.1.5") is not None
    assert r.zscore(KNOWN_GOOD_PREFIX + "alice", "203.0.113.9") is None


def test_backlog_of_old_events_raises_no_detection(r):
    import time

    old = time.time() - 3600
    push(r, [ev(old - T0 + i * 0.2, ip="203.0.113.77") for i in range(12)])
    runner = Runner(r, DetectionEngine(load_rules(RULES_DIR)), consumer="late", max_event_age_s=300)
    runner.start()
    runner.step(block_ms=10)
    assert r.xlen(STREAM_OUT) == 0
    assert r.xpending(STREAM_IN, GROUP)["pending"] == 0
