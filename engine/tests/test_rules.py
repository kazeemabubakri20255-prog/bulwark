from helpers import engine, ev, fired, run


def only(rule_id, dets):
    return [d for d in dets if d.rule_id == rule_id]


# ---- R1 fast brute force: 10 failures / 60 s / IP ----


def test_r1_fires_at_exactly_ten_failures():
    assert only("R1", run([ev(i) for i in range(10)]))


def test_r1_quiet_at_nine():
    assert not only("R1", run([ev(i) for i in range(9)]))


def test_r1_window_slides_out_old_failures():
    # 9 failures, a 2-minute pause, 9 more: never 10 inside 60 s.
    events = [ev(i) for i in range(9)] + [ev(120 + i) for i in range(9)]
    assert not only("R1", run(events))


def test_r1_counts_invalid_users_too():
    assert only("R1", run([ev(i, user=f"ghost{i}") for i in range(10)]))


def test_r1_is_per_ip():
    events = [ev(i, ip="203.0.113.1") for i in range(5)] + [
        ev(i, ip="203.0.113.2") for i in range(5)
    ]
    assert not only("R1", run(events))


# ---- R2 slow brute force: 30 failures / hour / IP ----


def test_r2_catches_paced_attack_that_r1_misses():
    events = [ev(i * 100) for i in range(30)]  # one every 100 s, under 50 minutes
    dets = run(events)
    assert only("R2", dets) and not only("R1", dets)


# ---- R3 spray: 5 distinct usernames failing / 10 min / IP ----


def test_r3_fires_on_five_usernames():
    assert only(
        "R3",
        run([ev(i * 10, user=u) for i, u in enumerate(["root", "alice", "bob", "carol", "dave"])]),
    )


def test_r3_quiet_on_one_username_many_times():
    assert not only("R3", run([ev(i, user="root") for i in range(50)]))


def test_r3_guard_ignores_ip_with_mostly_successes():
    fails = [
        ev(i, user=u) for i, u in enumerate(["user01", "user02", "user03", "user04", "user05"])
    ]
    wins = [ev(10 + i, user=f"user{i + 1:02d}", outcome="success") for i in range(25)]
    # success arrives first so the ratio is high when the 5th failure lands
    assert not only("R3", run(wins + [ev(40 + e.ts - fails[0].ts, user=e.username) for e in fails]))


# ---- R4 distributed: 5 IPs failing on one username / 10 min ----


def test_r4_fires_on_five_ips_one_account():
    events = [ev(i * 20, ip=f"192.0.2.{i}", user="carol") for i in range(5)]
    dets = only("R4", run(events))
    assert dets and dets[0].key_field == "username" and dets[0].key_value == "carol"
    assert dets[0].distinct == 5


def test_r4_quiet_on_four_ips():
    assert not only("R4", run([ev(i * 20, ip=f"192.0.2.{i}", user="carol") for i in range(4)]))


# ---- R5 stuffing: 10 real accounts, <=2 tries each, / 10 min / IP ----


def test_r5_fires_on_ten_real_accounts_one_try_each():
    assert only("R5", run([ev(i * 3, user=f"user{i + 1:02d}", surface="api") for i in range(10)]))


def test_r5_ignores_accounts_tried_more_than_twice():
    # 10 real accounts, but each hammered 3 times: brute force, not stuffing.
    events = [ev(i * 3 + k * 0.5, user=f"user{i + 1:02d}") for i in range(10) for k in range(3)]
    assert not only("R5", run(events))


def test_r5_ignores_unknown_usernames():
    assert not only("R5", run([ev(i, user=f"leaked{i}") for i in range(12)]))


# ---- R6 login after attack ----


def test_r6_fires_on_success_after_eight_failures_from_ip():
    events = [ev(i, user="alice") for i in range(8)] + [ev(10, user="alice", outcome="success")]
    dets = only("R6", run(events))
    assert dets and dets[0].key_field == "src_ip"
    assert dets[0].matched == 9


def test_r6_quiet_after_seven_failures():
    events = [ev(i, user="alice") for i in range(7)] + [ev(10, user="alice", outcome="success")]
    assert not only("R6", run(events))


def test_r6_per_account_needs_three_attacking_ips():
    # 9 failures on alice from 3 IPs, then success from a 4th IP.
    events = [ev(i, ip=f"192.0.2.{i % 3}", user="alice") for i in range(9)]
    events.append(ev(20, ip="198.51.100.99", user="alice", outcome="success"))
    dets = only("R6", run(events))
    assert [d.key_field for d in dets] == ["username"]


def test_r6_failures_older_than_window_do_not_count():
    events = [ev(i, user="alice") for i in range(10)] + [
        ev(16 * 60, user="alice", outcome="success")
    ]
    assert not only("R6", run(events))


# ---- R7 enumeration: 5 invalid usernames / 10 min / IP ----


def test_r7_fires_on_invalid_usernames_only():
    assert only("R7", run([ev(i, user=f"ghost{i}") for i in range(5)]))
    assert not only(
        "R7", run([ev(i, user=u) for i, u in enumerate(["root", "alice", "bob", "carol", "dave"])])
    )


# ---- engine behaviour ----


def test_cooldown_suppresses_repeats_then_fires_again():
    eng = engine()
    first = [d for i in range(40) for d in eng.process(ev(i * 0.5)) if d.rule_id == "R1"]
    assert len(first) == 1  # 40 failures in 20 s: one R1, not 31
    later = [d for i in range(10) for d in eng.process(ev(400 + i)) if d.rule_id == "R1"]
    assert len(later) == 1  # past the 5-minute cooldown, the ongoing attack fires again
    assert eng.suppressed["R1"] > 0


def test_late_event_lands_in_order():
    events = [ev(i) for i in range(9)]
    late = ev(4.5)  # arrives last but happened in the middle
    eng = engine()
    for e in events:
        eng.process(e)
    assert {d.rule_id for d in eng.process(late)} >= {"R1"}


def test_replay_mode_builds_state_without_emitting():
    eng = engine()
    for i in range(9):
        assert eng.process(ev(i), emit=False) == []
    assert [d.rule_id for d in eng.process(ev(9))].count("R1") == 1


def test_restored_cooldown_prevents_duplicate_after_restart():
    eng = engine()
    eng.restore_cooldown("R1", "src_ip", "203.0.113.10", fired_at=ev(0).ts)
    assert not [d for i in range(12) for d in eng.process(ev(i)) if d.rule_id == "R1"]


def test_detection_carries_evidence():
    dets = only("R1", run([ev(i * 0.5, user="root") for i in range(10)]))
    d = dets[0].to_dict()
    assert d["key_value"] == "203.0.113.10"
    assert d["matched"] == 10 and d["usernames"] == ["root"] and d["surfaces"] == ["ssh"]
    assert len(d["sample_event_ids"]) == 10
    assert d["first_seen"].endswith("Z") and d["attack"] == "T1110.001"


def test_idle_keys_are_forgotten():
    eng = engine()
    for i in range(2000):
        eng.process(ev(i * 10, ip=f"10.0.{i // 250}.{i % 250}"))
    for slot in eng._slots:
        assert len(slot.windows) < 2000


def test_benign_success_never_fires():
    assert fired(run([ev(i, outcome="success", user="alice") for i in range(100)])) == set()


# ---- evidence features used by the scorer ----


def test_scripted_attack_looks_machine_like():
    d = only("R1", run([ev(i * 0.2) for i in range(10)]))[0]  # perfectly steady, 5/s
    assert d.rate_per_s >= 1 and d.gap_cv is not None and d.gap_cv < 0.1


def test_human_paced_failures_look_irregular():
    gaps = [0, 3, 4, 15, 16, 30, 31, 33, 50, 58]  # bursty, uneven
    d = only("R1", run([ev(t) for t in gaps]))[0]
    assert d.rate_per_s < 1 and d.gap_cv > 0.5


def test_invalid_ratio():
    users = [f"ghost{i}" for i in range(6)] + ["root"] * 4
    d = only("R1", run([ev(i, user=u) for i, u in enumerate(users)]))[0]
    assert d.invalid_ratio == 0.6


def test_recently_flagged_tracks_per_ip_rules():
    eng = engine()
    for i in range(10):
        eng.process(ev(i))
    assert eng.recently_flagged("203.0.113.10", ev(100).ts)
    assert not eng.recently_flagged("203.0.113.10", ev(2000).ts)
    assert not eng.recently_flagged("198.51.100.1", ev(100).ts)
