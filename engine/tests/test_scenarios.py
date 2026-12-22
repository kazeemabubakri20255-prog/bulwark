"""Phase 2 gate, offline: each scenario fires the rules it should, and the
benign scenarios fire nothing that could get anyone blocked."""

import pytest

from helpers import (
    fired,
    run,
    s1_fast_ssh_bruteforce,
    s2_slow_spray,
    s3_distributed,
    s4_credential_stuffing,
    s5_bruteforce_then_success,
    s6_typo_user,
    s7_office_nat,
    s8_retry_loop,
)

# scenario -> (rules that must fire, rules that must NOT fire)
EXPECTED = {
    "S1 fast SSH brute force": (s1_fast_ssh_bruteforce, {"R1", "R2", "R3", "R7"}, {"R4", "R6"}),
    "S2 slow password spray": (s2_slow_spray, {"R3", "R2", "R7"}, {"R1", "R6"}),
    "S3 distributed attack": (s3_distributed, {"R4"}, {"R1", "R2", "R3", "R6"}),
    "S4 credential stuffing": (s4_credential_stuffing, {"R5", "R3"}, {"R6"}),
    "S5 brute force then success": (s5_bruteforce_then_success, {"R1", "R6"}, {"R4"}),
}


@pytest.mark.parametrize("name", EXPECTED)
def test_attack_scenarios(name):
    build, must, must_not = EXPECTED[name]
    got = fired(run(build()))
    assert must <= got, f"{name}: missing {must - got}, got {got}"
    assert not (must_not & got), f"{name}: unexpected {must_not & got}"


def test_s6_typo_user_fires_nothing():
    assert fired(run(s6_typo_user())) == set()


def test_s7_office_nat_fires_nothing():
    # 5 distinct users fail from one IP (R3's threshold) but 80% of attempts
    # succeed, so the success-ratio guard keeps R3 quiet.
    assert fired(run(s7_office_nat())) == set()


def test_s8_retry_loop_fires_only_the_low_score_rule():
    # A script retrying one old password 120 times an hour is noisy but not
    # an attack. Only R2 (base score 30, below the 50 needed to alert a
    # human) fires; the scorer in Phase 3 keeps it at "log only".
    dets = run(s8_retry_loop())
    assert fired(dets) == {"R2"}
    assert all(d.base_score < 50 for d in dets)


def test_attacks_mixed_with_benign_traffic():
    """Run everything at once: attacks are still caught, benign IPs stay clean."""
    benign_ips = {"100.64.1.5", "100.64.9.9"}
    events = (
        s1_fast_ssh_bruteforce() + s3_distributed() + s4_credential_stuffing()
        + s5_bruteforce_then_success() + s6_typo_user() + s7_office_nat()
    )
    dets = run(events)
    assert {"R1", "R3", "R4", "R5", "R6", "R7"} <= fired(dets)
    flagged = {d.key_value for d in dets if d.key_field == "src_ip"}
    assert not (flagged & benign_ips)
