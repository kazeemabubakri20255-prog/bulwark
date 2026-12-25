# needs BULWARK_TEST_REDIS, e.g. redis://localhost:6379/15

import json
import os

import pytest
from bulwark_scorer.enrichment import Allowlist, Enricher, IntelFile
from bulwark_scorer.runner import KNOWN_GOOD_PREFIX, STREAM_IN, STREAM_OUT, Scorer
from helpers import CFG, det

URL = os.environ.get("BULWARK_TEST_REDIS")
pytestmark = pytest.mark.skipif(not URL, reason="set BULWARK_TEST_REDIS to run")
ENRICH = [{"cidr": "203.0.113.0/24", "hosting": True, "abuse_confidence": 90}]


@pytest.fixture
def r():
    import redis

    conn = redis.from_url(URL, decode_responses=True)
    conn.flushdb()
    yield conn
    conn.flushdb()


def scorer(r, name="s1", key=b""):
    s = Scorer(r, Enricher(Allowlist([]), IntelFile(ENRICH)), CFG, consumer=name, signing_key=key)
    s.start()
    return s


def push(r, *dets):
    for d in dets:
        r.xadd(STREAM_IN, {"detection": json.dumps(d)})


def decisions(r):
    return [json.loads(f["decision"]) for _, f in r.xrange(STREAM_OUT)]


def drain(s):
    while s.step(block_ms=50):
        pass


def test_detection_in_decision_out(r):
    push(r, det(usernames=["root"], rate_per_s=10, gap_cv=0.05))
    drain(scorer(r))
    (d,) = decisions(r)
    assert d["verdict"] == "block" and d["score"] == 95
    assert d["intel"]["hosting"] is True


def test_second_rule_on_same_ip_gets_correlation_points(r):
    push(r, det("R1", base=40), det("R3", "password-spray", base=45))
    drain(scorer(r))
    second = decisions(r)[1]
    assert any("R1" in x["reason"] and x["points"] == 10 for x in second["reasons"])


def test_correlation_survives_a_restart(r):
    push(r, det("R1", base=40))
    drain(scorer(r, "a"))
    s = scorer(r, "b")  # fresh process, empty memory
    push(r, det("R3", "password-spray", base=45))
    drain(s)
    assert any("R1" in x["reason"] for x in decisions(r)[1]["reasons"])


def test_known_good_login_read_from_redis(r):
    from datetime import datetime

    t = datetime.fromisoformat("2027-01-15T07:00:00+00:00").timestamp()
    r.zadd(KNOWN_GOOD_PREFIX + "bob", {"203.0.113.10": t})
    push(r, det(usernames=["bob"]))
    drain(scorer(r))
    assert any(x["points"] == -30 for x in decisions(r)[0]["reasons"])


def test_decisions_are_signed(r):
    import hashlib
    import hmac

    push(r, det())
    drain(scorer(r, key=b"k3y"))
    ((_, fields),) = r.xrange(STREAM_OUT)
    want = hmac.new(b"k3y", fields["decision"].encode(), hashlib.sha256).hexdigest()
    assert fields["sig"] == want
