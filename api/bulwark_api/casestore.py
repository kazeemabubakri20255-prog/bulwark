from __future__ import annotations

import json
from datetime import datetime, timedelta
from importlib import resources

import psycopg
from psycopg.types.json import Jsonb

CASE_GAP = timedelta(hours=1)
VERDICT_RANK = {"ignore": 0, "log": 1, "escalate": 2, "block": 3}


def ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def migrate(conn: psycopg.Connection) -> None:
    conn.execute(resources.files("bulwark_api").joinpath("schema.sql").read_text())
    conn.commit()


class CaseStore:
    def __init__(self, conn: psycopg.Connection) -> None:
        self.conn = conn

    def case_for(self, key_field: str, key_value: str, first: datetime, last: datetime) -> int:
        row = self.conn.execute(
            """SELECT id FROM cases
               WHERE key_field = %s AND key_value = %s AND status = 'open' AND last_seen >= %s
               ORDER BY last_seen DESC LIMIT 1""",
            (key_field, key_value, first - CASE_GAP),
        ).fetchone()
        if row:
            self.conn.execute(
                """UPDATE cases SET last_seen = GREATEST(last_seen, %s),
                   first_event_at = LEAST(first_event_at, %s) WHERE id = %s""",
                (last, first, row[0]),
            )
            return row[0]
        return self.conn.execute(
            """INSERT INTO cases (key_field, key_value, first_event_at, last_seen)
               VALUES (%s, %s, %s, %s) RETURNING id""",
            (key_field, key_value, first, last),
        ).fetchone()[0]

    def add_detection(self, det: dict) -> int:
        first, last = ts(det["first_seen"]), ts(det["last_seen"])
        case_id = self.case_for(det["key_field"], det["key_value"], first, last)
        self.conn.execute(
            """INSERT INTO detections
               (id, case_id, rule_id, rule_name, base_score, first_seen, last_seen, summary, body)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT (id) DO NOTHING""",
            (
                det["detection_id"],
                case_id,
                det["rule_id"],
                det["rule_name"],
                det["base_score"],
                first,
                last,
                det["summary"],
                Jsonb(det),
            ),
        )
        self.conn.execute(
            """UPDATE cases SET rules = (SELECT array_agg(DISTINCT r ORDER BY r)
               FROM unnest(array_append(rules, %s)) AS r) WHERE id = %s""",
            (det["rule_id"], case_id),
        )
        return case_id

    def add_decision(self, d: dict, at: datetime) -> int:
        row = self.conn.execute(
            "SELECT case_id FROM detections WHERE id = %s", (d["detection_id"],)
        ).fetchone()
        case_id = row[0] if row else self.case_for(d["key_field"], d["key_value"], at, at)
        self.conn.execute(
            """INSERT INTO decisions (id, case_id, detection_id, rule_id, score, verdict, reasons,
               actions, summary, scorer_version, created_at)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT (id) DO NOTHING""",
            (
                d["decision_id"],
                case_id,
                d["detection_id"],
                d["rule_id"],
                d["score"],
                d["verdict"],
                Jsonb(d["reasons"]),
                Jsonb(d["actions"]),
                d["summary"],
                d.get("scorer_version", ""),
                at,
            ),
        )
        intel = d.get("intel") or {}
        case = self.conn.execute(
            "SELECT verdict, score FROM cases WHERE id = %s", (case_id,)
        ).fetchone()
        if (VERDICT_RANK.get(d["verdict"], 0), d["score"]) > (
            VERDICT_RANK.get(case[0], 0),
            case[1],
        ):
            self.conn.execute(
                """UPDATE cases SET verdict = %s, score = %s,
                   country = COALESCE(%s, country), network = COALESCE(%s, network),
                   asn = COALESCE(%s, asn) WHERE id = %s""",
                (
                    d["verdict"],
                    d["score"],
                    intel.get("country"),
                    intel.get("as_org"),
                    intel.get("asn"),
                    case_id,
                ),
            )
        if intel.get("ip") and intel["ip"] != "0.0.0.0":
            self.conn.execute(
                """INSERT INTO enrichments (ip, intel, fetched_at) VALUES (%s, %s, %s)
                   ON CONFLICT (ip) DO UPDATE SET intel = EXCLUDED.intel,
                   fetched_at = EXCLUDED.fetched_at""",
                (intel["ip"], Jsonb(intel), at),
            )
        self.conn.execute(
            "UPDATE actions SET case_id = %s WHERE decision_id = %s AND case_id IS NULL",
            (case_id, d["decision_id"]),
        )
        return case_id

    def _case_by_target(self, target: str) -> int | None:
        row = self.conn.execute(
            "SELECT id FROM cases WHERE key_value = %s ORDER BY last_seen DESC LIMIT 1", (target,)
        ).fetchone()
        return row[0] if row else None

    def add_action(self, stream_id: str, a: dict) -> int | None:
        case_id = None
        if a.get("decision_id"):
            row = self.conn.execute(
                "SELECT case_id FROM decisions WHERE id = %s", (a["decision_id"],)
            ).fetchone()
            case_id = row[0] if row else None
        if case_id is None and a["type"] == "unlock_account":
            row = self.conn.execute(
                """SELECT case_id FROM actions WHERE type = 'lock_account' AND target = %s
                   ORDER BY at DESC LIMIT 1""",
                (a["target"],),
            ).fetchone()
            case_id = row[0] if row else None
        if case_id is None and a.get("target"):
            case_id = self._case_by_target(a["target"])
        at = ts(a["at"])
        self.conn.execute(
            """INSERT INTO actions (stream_id, case_id, decision_id, at, type, target, ttl_s,
               result, detail, actor) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
               ON CONFLICT (stream_id) DO NOTHING""",
            (
                stream_id,
                case_id,
                a.get("decision_id") or None,
                at,
                a["type"],
                a.get("target", ""),
                a.get("ttl_s"),
                a["result"],
                a.get("detail", ""),
                a.get("actor", "auto"),
            ),
        )
        if case_id and a["type"] == "block_ip" and a["result"] == "applied":
            self.conn.execute(
                "UPDATE cases SET blocked_at = COALESCE(blocked_at, %s) WHERE id = %s",
                (at, case_id),
            )
        if a.get("actor", "auto") != "auto" or a["result"] == "refused":
            self.audit(
                stream_id,
                at,
                a.get("actor", "auto"),
                a["type"],
                a.get("target", ""),
                {"result": a["result"], "detail": a.get("detail", "")},
            )
        return case_id

    def add_feedback(self, stream_id: str, fb: dict) -> None:
        at = ts(fb["at"])
        case_id = self._case_by_target(fb["ip"])
        if case_id:
            self.conn.execute(
                "UPDATE cases SET label = %s, status = 'closed', closed_at = %s WHERE id = %s",
                (fb.get("label", "false_positive"), at, case_id),
            )
        self.audit(
            stream_id,
            at,
            fb.get("actor", ""),
            "feedback",
            fb["ip"],
            {"label": fb.get("label"), "case_id": case_id},
        )

    def audit(self, stream_id, at, actor, kind, target, detail) -> None:
        self.conn.execute(
            """INSERT INTO audit_log (stream_id, at, actor, kind, target, detail)
               VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT (stream_id) DO NOTHING""",
            (stream_id, at, actor, kind, target, Jsonb(detail)),
        )

    def close_stale(self, now: datetime) -> int:
        cur = self.conn.execute(
            """UPDATE cases SET status = 'closed', closed_at = last_seen + %s
               WHERE status = 'open' AND last_seen < %s""",
            (CASE_GAP, now - CASE_GAP),
        )
        return cur.rowcount


def stream_time(entry_id: str) -> datetime:
    from datetime import UTC

    return datetime.fromtimestamp(int(entry_id.split("-")[0]) / 1000, tz=UTC)


def apply(store: CaseStore, stream: str, entry_id: str, fields: dict) -> None:
    if stream == "bulwark:detections":
        store.add_detection(json.loads(fields["detection"]))
    elif stream == "bulwark:decisions":
        store.add_decision(json.loads(fields["decision"]), stream_time(entry_id))
    elif stream == "bulwark:actions":
        store.add_action(f"a:{entry_id}", json.loads(fields["action"]))
    elif stream == "bulwark:feedback":
        store.add_feedback(f"f:{entry_id}", fields)
