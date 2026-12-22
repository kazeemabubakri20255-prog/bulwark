import pytest
from bulwark_scorer.scoring import ScoringConfig
from helpers import CFG, det, intel, score


def points(decision):
    return [r["points"] for r in decision.reasons]


# ---------- the design doc's worked examples, exactly ----------


def test_worked_example_hydra_from_a_vps_scores_95_and_blocks():
    """Design doc: R1 40 + VPS 10 + timing 10 + root 10 + AbuseIPDB 25 = 95, block."""
    d = det(usernames=["root"], rate_per_s=10.0, gap_cv=0.05)
    dec = score(d, intel(hosting=True, abuse_confidence=92, as_org="ExampleVPS"))
    assert dec.score == 95
    assert sorted(points(dec)) == sorted([40, 25, 10, 10, 10])
    assert dec.verdict == "block"
    assert [a["type"] for a in dec.actions] == ["block_ip", "notify"]
    assert dec.actions[0]["target"] == "203.0.113.10"


def test_worked_example_typo_user_scores_10_and_is_only_logged():
    """Design doc: even if R1 fired, -30 for a known-good login keeps it at 10, log only."""
    d = det(usernames=["bob"], rate_per_s=0.2, gap_cv=1.1)
    dec = score(d, intel(abuse_confidence=0), known_good=True)
    assert dec.score == 10
    assert dec.verdict == "log" and dec.actions == []


# ---------- thresholds ----------


@pytest.mark.parametrize(
    "extra,verdict", [(9, "log"), (10, "escalate"), (39, "escalate"), (40, "block")]
)
def test_threshold_edges(extra, verdict):
    # base 40 + correlated rules gives exact totals: 49/50 and 79/80
    cfg = ScoringConfig(
        block=80,
        escalate=50,
        points={**CFG.points, "correlated_rules": {"per_rule": extra, "max": 100, "window": "1h"}},
        always_escalate=frozenset(),
        lock_account=frozenset(),
    )
    dec = score(det(), others={"R7"}, cfg=cfg)
    assert dec.score == 40 + extra and dec.verdict == verdict


def test_score_is_clamped_to_100_and_0():
    d = det(base=60, usernames=["root", "admin"], rate_per_s=5, gap_cv=0.1, invalid_ratio=0.9)
    assert (
        score(
            d, intel(hosting=True, is_tor=True, abuse_confidence=100), others={"R1", "R3", "R7"}
        ).score
        == 100
    )
    low = det(base=20, success_ratio=0.9)
    assert score(low, intel(shared_nat=True), known_good=True).score == 0


# ---------- each evidence rule ----------


def test_reputation_bands():
    assert 25 in points(score(det(), intel(abuse_confidence=75)))
    assert 10 in points(score(det(), intel(abuse_confidence=25)))
    assert points(score(det(), intel(abuse_confidence=24))) == [40]


def test_tor_and_hosting():
    assert sorted(points(score(det(), intel(is_tor=True, hosting=True)))) == [10, 15, 40]


def test_mostly_invalid_usernames_needs_more_than_half():
    assert 10 in points(score(det(invalid_ratio=0.51)))
    assert points(score(det(invalid_ratio=0.5))) == [40]


def test_common_target_names():
    dec = score(det(usernames=["oracle", "alice"]))
    assert any("oracle" in r["reason"] and r["points"] == 10 for r in dec.reasons)


def test_machine_timing_needs_speed_and_steadiness():
    assert 10 in points(score(det(rate_per_s=3, gap_cv=0.2)))
    assert points(score(det(rate_per_s=3, gap_cv=0.9))) == [40]  # fast but irregular: a person
    assert points(score(det(rate_per_s=0.5, gap_cv=0.1))) == [40]  # steady but slow
    assert points(score(det(rate_per_s=3, gap_cv=None))) == [40]  # too few attempts to tell


def test_correlated_rules_capped_at_20():
    assert 10 in points(score(det(), others={"R7"}))
    assert 20 in points(score(det(), others={"R2", "R3", "R7"}))
    assert points(score(det(), others={"R1"})) == [40]  # its own rule does not count


def test_shared_nat_only_with_normal_success_ratio():
    assert -25 in points(score(det(success_ratio=0.5), intel(shared_nat=True)))
    assert -25 not in points(score(det(success_ratio=0.1), intel(shared_nat=True)))


# ---------- verdict special cases ----------


def test_allowlisted_is_always_ignored():
    d = det(usernames=["root"], rate_per_s=10, gap_cv=0.0)
    dec = score(d, intel(scope="allowlisted", hosting=True, abuse_confidence=100))
    assert dec.verdict == "ignore" and dec.actions == []


def test_login_after_attack_always_reaches_a_human():
    dec = score(det("R6", "login-after-attack", base=60, usernames=["alice"]), known_good=True)
    assert dec.verdict == "escalate"
    assert -30 not in points(dec)  # the attacker's own login must not count as "known good"


def test_login_after_attack_at_80_blocks_and_locks_the_account():
    d = det("R6", "login-after-attack", base=60, usernames=["alice"])
    dec = score(d, intel(hosting=True), others={"R1"})
    assert dec.score == 80 and dec.verdict == "block"
    assert {(a["type"], a["target"]) for a in dec.actions} == {
        ("block_ip", "203.0.113.10"),
        ("lock_account", "alice"),
        ("notify", "telegram"),
    }


def test_account_keyed_detection_never_blocks_an_ip():
    d = det(
        "R4",
        "distributed-attack",
        base=35,
        key_field="username",
        key_value="carol",
        src_ips=["192.0.2.1", "192.0.2.2"],
        usernames=["carol"],
    )
    dec = score(d, intel("192.0.2.1", hosting=True, abuse_confidence=100, is_tor=True))
    assert dec.score >= 80
    assert dec.verdict == "escalate"
    assert all(a["type"] != "block_ip" for a in dec.actions)


def test_account_keyed_login_after_attack_locks_the_account():
    d = det(
        "R6",
        "login-after-attack",
        base=60,
        key_field="username",
        key_value="alice",
        src_ips=["192.0.2.1", "192.0.2.2", "192.0.2.3"],
    )
    dec = score(d, intel("192.0.2.1", hosting=True, abuse_confidence=90))
    assert dec.verdict == "escalate"
    assert ("lock_account", "alice") in {(a["type"], a["target"]) for a in dec.actions}


def test_every_point_has_a_reason():
    d = det(usernames=["root"], rate_per_s=4, gap_cv=0.1, invalid_ratio=0.8, success_ratio=0.4)
    dec = score(
        d, intel(hosting=True, is_tor=True, abuse_confidence=50, shared_nat=True), others={"R3"}
    )
    assert sum(points(dec)) == dec.score
    assert all(r["reason"] for r in dec.reasons)


def test_config_rejects_bad_thresholds(tmp_path):
    bad = tmp_path / "s.yaml"
    bad.write_text("thresholds: {block: 40, escalate: 60}\npoints: {}\n")
    with pytest.raises(ValueError):
        ScoringConfig.load(bad)


def test_login_after_attack_escalates_even_when_its_score_is_low():
    # A shared-NAT office IP knocks 25 points off: R6 lands at 35, under the
    # escalate threshold, and must still go to a human.
    d = det("R6", "login-after-attack", base=60, usernames=["alice"], success_ratio=0.6)
    dec = score(d, intel(shared_nat=True))
    assert dec.score == 35
    assert dec.verdict == "escalate"
