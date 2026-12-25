from datetime import UTC, datetime

from bulwark_api.casestore import apply, ts
from bulwark_api.sync import Sync
from conftest import action, as_fields, decision, detection


def case(conn, case_id):
    cur = conn.execute("SELECT * FROM cases WHERE id = %s", (case_id,))
    cols = [c.name for c in cur.description]
    return dict(zip(cols, cur.fetchone(), strict=True))


def test_block_flow_builds_one_case(conn, store):
    case_id = store.add_detection(detection())
    assert store.add_decision(decision(), ts("2027-01-15T08:00:00.430Z")) == case_id
    assert store.add_action("a:1", action()) == case_id

    c = case(conn, case_id)
    assert (c["verdict"], c["score"], c["country"], c["network"]) == (
        "block",
        85,
        "NL",
        "LabHost VPS",
    )
    assert c["rules"] == ["R1"]
    assert (c["blocked_at"] - c["first_event_at"]).total_seconds() == 0.5


def test_more_rules_same_attacker_join_the_case(conn, store):
    first = store.add_detection(detection())
    second = store.add_detection(
        detection("DET2", rule="R3", first="2027-01-15T08:20:00Z", last="2027-01-15T08:21:00Z")
    )
    assert first == second
    assert case(conn, first)["rules"] == ["R1", "R3"]


def test_gap_of_more_than_an_hour_opens_a_new_case(store):
    first = store.add_detection(detection())
    later = store.add_detection(
        detection("DET2", first="2027-01-15T10:00:00Z", last="2027-01-15T10:00:01Z")
    )
    assert first != later


def test_lower_verdict_does_not_downgrade_case(conn, store):
    case_id = store.add_detection(detection())
    store.add_decision(decision(), ts("2027-01-15T08:00:01Z"))
    store.add_decision(decision("DEC2", score=30, verdict="log"), ts("2027-01-15T08:00:02Z"))
    assert (case(conn, case_id)["verdict"], case(conn, case_id)["score"]) == ("block", 85)


def test_action_before_its_decision_is_linked_later(conn, store):
    case_id = store.add_detection(detection())
    store.add_action("a:1", action(ip="198.51.100.1"))
    store.add_decision(decision(), ts("2027-01-15T08:00:01Z"))
    row = conn.execute("SELECT case_id FROM actions WHERE stream_id = 'a:1'").fetchone()
    assert row[0] == case_id


def test_manual_unblock_and_feedback_close_case_and_audit(conn, store):
    case_id = store.add_detection(detection())
    store.add_decision(decision(), ts("2027-01-15T08:00:01Z"))
    store.add_action("a:2", action("unblock_ip", actor="kazeem", dec_id=""))
    store.add_feedback(
        "f:1",
        {
            "ip": "203.0.113.9",
            "label": "false_positive",
            "actor": "kazeem",
            "at": "2027-01-15T08:05:00Z",
        },
    )
    c = case(conn, case_id)
    assert (c["status"], c["label"]) == ("closed", "false_positive")
    kinds = [r[0] for r in conn.execute("SELECT kind FROM audit_log ORDER BY id")]
    assert kinds == ["unblock_ip", "feedback"]


def test_auto_actions_are_not_in_audit_log_but_refusals_are(conn, store):
    store.add_detection(detection())
    store.add_action("a:1", action())
    store.add_action("a:2", action("decision", result="refused", dec_id=""))
    assert [r[0] for r in conn.execute("SELECT kind FROM audit_log")] == ["decision"]


def test_replaying_entries_is_harmless(conn, store):
    for _ in range(2):
        apply(store, "bulwark:detections", "1-0", as_fields("detection", detection()))
        apply(store, "bulwark:actions", "3-0", as_fields("action", action()))
    assert conn.execute("SELECT count(*) FROM detections").fetchone()[0] == 1
    assert conn.execute("SELECT count(*) FROM actions").fetchone()[0] == 1


def test_close_stale(conn, store):
    case_id = store.add_detection(detection())
    assert store.close_stale(datetime(2027, 1, 15, 12, tzinfo=UTC)) == 1
    assert case(conn, case_id)["status"] == "closed"


def test_sync_reads_streams_and_resumes(conn, rdb):
    rdb.xadd("bulwark:detections", as_fields("detection", detection()))
    rdb.xadd("bulwark:decisions", as_fields("decision", decision()))
    rdb.xadd("bulwark:actions", as_fields("action", action()))
    rdb.xadd("bulwark:actions", {"action": "{not json"})
    sync = Sync(rdb, conn)
    assert sync.step() == 4
    assert sync.step() == 0

    rdb.xadd(
        "bulwark:feedback",
        {
            "ip": "203.0.113.9",
            "label": "false_positive",
            "actor": "kazeem",
            "at": "2027-01-15T08:05:00Z",
        },
    )
    again = Sync(rdb, conn)
    assert again.step() == 1
    assert conn.execute("SELECT label FROM cases").fetchone()[0] == "false_positive"
