"""The shipped rule files load, and broken rule files are rejected clearly."""

import pytest

from bulwark_engine.rules import RuleError, load_rule, load_rules, parse_duration
from helpers import RULES_DIR


def test_all_rules_load():
    rules = load_rules(RULES_DIR)
    assert [r.id for r in rules] == ["R1", "R2", "R3", "R4", "R5", "R6", "R7"]
    for r in rules:
        assert r.attack.startswith("T") and 0 < r.base_score <= 100 and r.description


@pytest.mark.parametrize("text,seconds", [("60s", 60), ("10m", 600), ("1h", 3600), ("500ms", 0.5), (30, 30)])
def test_durations(text, seconds):
    assert parse_duration(text) == seconds


GOOD = {"id": "X1", "name": "x", "attack": "T1110", "type": "count", "key": "src_ip",
        "window": "1m", "cooldown": "1m", "base_score": 10, "threshold": 3}


@pytest.mark.parametrize(
    "change,message",
    [
        ({"type": "magic"}, "type must be"),
        ({"key": "password"}, "key must be"),
        ({"base_score": 150}, "0-100"),
        ({"window": "soon"}, "bad duration"),
        ({"threshold": 0}, "threshold"),
        ({"match": {"password": ["x"]}}, "unknown event field"),
    ],
)
def test_bad_rules_rejected(change, message):
    with pytest.raises(RuleError, match=message):
        load_rule({**GOOD, **change})


def test_missing_fields_rejected():
    bad = dict(GOOD)
    del bad["attack"]
    with pytest.raises(RuleError, match="missing"):
        load_rule(bad)
