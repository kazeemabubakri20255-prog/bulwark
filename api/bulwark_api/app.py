from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from statistics import median

import redis
from fastapi import Depends, FastAPI, Header, HTTPException
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool
from pydantic import BaseModel

from .casestore import migrate

MODES = ("enforce", "dry-run", "paused")


class Settings:
    def __init__(self) -> None:
        self.database_url = os.environ["DATABASE_URL"]
        self.redis_url = os.environ.get("REDIS_URL", "redis://redis:6379/0")
        self.api_token = os.environ.get("API_TOKEN", "")
        self.command_key = os.environ.get("COMMAND_KEY", "").encode()
        self.default_mode = os.environ.get("DEFAULT_MODE", "enforce")
        self.allowlist = [
            c.strip() for c in os.environ.get("ALLOWLIST", "").split(",") if c.strip()
        ]
        self.target = {
            "name": os.environ.get("TARGET_NAME", "Lagos"),
            "lat": float(os.environ.get("TARGET_LAT", "6.52")),
            "lon": float(os.environ.get("TARGET_LON", "3.38")),
        }


class ModeIn(BaseModel):
    mode: str


class TargetIn(BaseModel):
    target: str


def iso(value):
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z") if value else None


def create_app(settings: Settings | None = None) -> FastAPI:
    s = settings or Settings()
    pool = ConnectionPool(
        s.database_url,
        min_size=1,
        max_size=4,
        open=False,
        kwargs={"autocommit": True, "row_factory": dict_row},
    )
    r = redis.from_url(s.redis_url, decode_responses=True)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        pool.open(wait=True)
        with pool.connection() as conn:
            migrate(conn)
        yield
        pool.close()

    app = FastAPI(title="Bulwark case store", docs_url=None, redoc_url=None, lifespan=lifespan)

    def q(sql: str, *args) -> list[dict]:
        with pool.connection() as conn:
            return conn.execute(sql, args).fetchall()

    def mode() -> str:
        return r.get("bulwark:responder:mode") or s.default_mode

    def require_token(authorization: str = Header("")) -> None:
        if not s.api_token or not s.command_key:
            raise HTTPException(503, "controls are off: set API_TOKEN and COMMAND_KEY")
        if not hmac.compare_digest(authorization, f"Bearer {s.api_token}"):
            raise HTTPException(401, "bad token")

    def send(cmd: str, arg: str, actor: str) -> dict:
        command = {
            "id": secrets.token_hex(8),
            "cmd": cmd,
            "arg": arg,
            "actor": actor,
            "at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        }
        payload = json.dumps(command, separators=(",", ":"))
        sig = hmac.new(s.command_key, payload.encode(), hashlib.sha256).hexdigest()
        r.xadd(
            "bulwark:commands", {"command": payload, "sig": sig}, maxlen=10_000, approximate=True
        )
        return {"accepted": True, "command": command}

    @app.get("/healthz")
    def healthz() -> dict:
        q("SELECT 1")
        r.ping()
        return {"ok": True}

    @app.get("/api/overview")
    def overview(window_s: int = 3600) -> dict:
        since = datetime.now(UTC) - timedelta(seconds=window_s)
        cases = q(
            """SELECT id, key_field, key_value, verdict, score, country, network, rules,
                      first_event_at, blocked_at, label
               FROM cases WHERE last_seen >= %s ORDER BY last_seen DESC LIMIT 200""",
            since,
        )
        ttb = [
            (c["blocked_at"] - c["first_event_at"]).total_seconds()
            for c in cases
            if c["blocked_at"]
        ]
        sources: dict[str, int] = {}
        for c in cases:
            if c["country"]:
                sources[c["country"]] = sources.get(c["country"], 0) + 1
        rules = q(
            """SELECT rule_id, count(*) AS n FROM detections WHERE last_seen >= %s
               GROUP BY rule_id ORDER BY rule_id""",
            since,
        )
        recent = r.xrange(
            "bulwark:auth", min=f"{int((time.time() - 60) * 1000)}-0", max="+", count=20_000
        )
        return {
            "mode": mode(),
            "target": s.target,
            "kpis": {
                "blocked": sum(1 for c in cases if c["verdict"] == "block"),
                "review": sum(1 for c in cases if c["verdict"] == "escalate" and not c["label"]),
                "median_ttb_s": round(median(ttb), 2) if ttb else None,
                "attempts_per_min": len(recent),
            },
            "arcs": [
                {
                    "case_id": c["id"],
                    "key_field": c["key_field"],
                    "key_value": c["key_value"],
                    "verdict": c["verdict"],
                    "score": c["score"],
                    "country": c["country"],
                    "network": c["network"],
                    "banned": c["blocked_at"] is not None,
                }
                for c in cases[:40]
            ],
            "top_sources": sorted(
                ({"country": k, "cases": v} for k, v in sources.items()),
                key=lambda x: -x["cases"],
            )[:6],
            "rules": rules,
        }

    @app.get("/api/decisions")
    def decisions(limit: int = 20) -> list[dict]:
        rows = q(
            """SELECT d.id, d.case_id, d.rule_id, d.score, d.verdict, d.summary, d.created_at,
                      c.key_field, c.key_value
               FROM decisions d JOIN cases c ON c.id = d.case_id
               ORDER BY d.created_at DESC LIMIT %s""",
            min(limit, 200),
        )
        return [{**row, "created_at": iso(row["created_at"])} for row in rows]

    @app.get("/api/events")
    def events(limit: int = 30) -> list[dict]:
        out = []
        for _, fields in r.xrevrange("bulwark:auth", count=min(limit, 500)):
            e = json.loads(fields["event"])
            out.append(
                {
                    k: e.get(k)
                    for k in (
                        "event_id",
                        "ts",
                        "surface",
                        "src_ip",
                        "username",
                        "outcome",
                        "user_exists",
                    )
                }
            )
        return out

    @app.get("/api/tape")
    def tape(window_s: int = 300, rows: int = 8) -> dict:
        now = time.time()
        window_s = max(30, min(window_s, 3600))
        start = now - window_s
        sources: dict[str, list] = {}
        for _, fields in r.xrange(
            "bulwark:auth", min=f"{int(start * 1000)}-0", max="+", count=50_000
        ):
            e = json.loads(fields["event"])
            t = datetime.fromisoformat(e["ts"].replace("Z", "+00:00")).timestamp()
            sources.setdefault(e["src_ip"], []).append(
                [round(t - start, 2), e["outcome"], e["surface"]]
            )
        busiest = sorted(sources, key=lambda ip: (-len(sources[ip]), ip))[: min(rows, 20)]
        out = []
        for ip in busiest:
            c = q(
                """SELECT id, verdict, score, rules, country, network, blocked_at FROM cases
                   WHERE key_value = %s ORDER BY last_seen DESC LIMIT 1""",
                ip,
            )
            c = c[0] if c else None
            banned_at = c["blocked_at"].timestamp() - start if c and c["blocked_at"] else None
            out.append(
                {
                    "ip": ip,
                    "events": sources[ip],
                    "case_id": c and c["id"],
                    "verdict": c["verdict"] if c else None,
                    "score": c and c["score"],
                    "rules": c["rules"] if c else [],
                    "country": c and c["country"],
                    "network": c and c["network"],
                    "banned_at": round(banned_at, 2) if banned_at is not None else None,
                }
            )
        return {"window_s": window_s, "now": iso(datetime.fromtimestamp(now, UTC)), "sources": out}

    @app.get("/api/cases")
    def cases(status: str | None = None, verdict: str | None = None, limit: int = 100) -> list:
        rows = q(
            """SELECT id, key_field, key_value, status, verdict, score, label, rules, country,
                      network, first_event_at, last_seen, blocked_at
               FROM cases
               WHERE (%s::text IS NULL OR status = %s) AND (%s::text IS NULL OR verdict = %s)
               ORDER BY last_seen DESC LIMIT %s""",
            status,
            status,
            verdict,
            verdict,
            min(limit, 500),
        )
        return [_case_out(row) for row in rows]

    @app.get("/api/cases/{case_id}")
    def case(case_id: int) -> dict:
        rows = q("SELECT * FROM cases WHERE id = %s", case_id)
        if not rows:
            raise HTTPException(404, "no such case")
        dets = q("SELECT * FROM detections WHERE case_id = %s ORDER BY first_seen", case_id)
        decs = q("SELECT * FROM decisions WHERE case_id = %s ORDER BY created_at", case_id)
        acts = q("SELECT * FROM actions WHERE case_id = %s ORDER BY at", case_id)
        enr = q("SELECT intel FROM enrichments WHERE ip = %s", rows[0]["key_value"])
        # the decision that caused the ban, if there was one, else the strongest
        ban = next(
            (
                a
                for a in acts
                if a["type"] == "block_ip" and a["result"] == "applied" and a["decision_id"]
            ),
            None,
        )
        top = next((d for d in decs if ban and d["id"] == ban["decision_id"]), None)
        top = top or max(decs, key=lambda d: (d["score"], d["created_at"]), default=None)
        return {
            "case": _case_out(rows[0]),
            "intel": enr[0]["intel"] if enr else None,
            "detections": [
                {
                    "id": d["id"],
                    "rule_id": d["rule_id"],
                    "rule_name": d["rule_name"],
                    "base_score": d["base_score"],
                    "first_seen": iso(d["first_seen"]),
                    "last_seen": iso(d["last_seen"]),
                    "summary": d["summary"],
                    "matched": d["body"].get("matched"),
                    "usernames": d["body"].get("usernames", []),
                    "surfaces": d["body"].get("surfaces", []),
                }
                for d in dets
            ],
            "decisions": [
                {
                    "id": d["id"],
                    "rule_id": d["rule_id"],
                    "score": d["score"],
                    "verdict": d["verdict"],
                    "reasons": d["reasons"],
                    "actions": d["actions"],
                    "summary": d["summary"],
                    "created_at": iso(d["created_at"]),
                }
                for d in decs
            ],
            "top_decision": top and top["id"],
            "actions": [
                {
                    "at": iso(a["at"]),
                    "type": a["type"],
                    "target": a["target"],
                    "ttl_s": a["ttl_s"],
                    "result": a["result"],
                    "detail": a["detail"],
                    "actor": a["actor"],
                    "decision_id": a["decision_id"],
                }
                for a in acts
            ],
            "timeline": _timeline(rows[0], dets, decs, acts),
        }

    @app.get("/api/bans")
    def bans() -> dict:
        now = datetime.now(UTC)
        active = []
        for ip, until in r.hgetall("bulwark:bans:active").items():
            expires = datetime.fromisoformat(until.replace("Z", "+00:00"))
            if expires <= now:
                continue
            c = q(
                """SELECT id, verdict, score, rules, network, country FROM cases
                   WHERE key_value = %s ORDER BY last_seen DESC LIMIT 1""",
                ip,
            )
            prior = r.zcard(f"bulwark:bans:history:{ip}")
            active.append(
                {
                    "ip": ip,
                    "expires": iso(expires),
                    "expires_in_s": int((expires - now).total_seconds()),
                    "ban_number": prior or 1,
                    "case": _case_out(c[0]) if c else None,
                }
            )
        locks = q(
            """SELECT DISTINCT ON (target) target, type, at, case_id FROM actions
               WHERE type IN ('lock_account', 'unlock_account') AND result = 'applied'
               ORDER BY target, at DESC"""
        )
        return {
            "mode": mode(),
            "bans": sorted(active, key=lambda b: b["expires_in_s"], reverse=True),
            "locked_accounts": [
                {"username": row["target"], "at": iso(row["at"]), "case_id": row["case_id"]}
                for row in locks
                if row["type"] == "lock_account"
            ],
            "allowlist": s.allowlist,
            "breaker": {
                "limit": 30,
                "bans_last_minute": q(
                    """SELECT count(*) AS n FROM actions WHERE type = 'block_ip'
                   AND result = 'applied' AND at > now() - interval '1 minute'"""
                )[0]["n"],
            },
        }

    @app.get("/api/metrics")
    def metrics() -> dict:
        cs = q("""SELECT verdict, label, first_event_at, blocked_at, rules, key_value, id
                  FROM cases ORDER BY first_event_at DESC LIMIT 1000""")
        ttb = sorted(
            (c["blocked_at"] - c["first_event_at"]).total_seconds() for c in cs if c["blocked_at"]
        )
        by_verdict: dict[str, int] = {}
        for c in cs:
            by_verdict[c["verdict"]] = by_verdict.get(c["verdict"], 0) + 1
        return {
            "cases": len(cs),
            "by_verdict": by_verdict,
            "false_positives": sum(1 for c in cs if c["label"] == "false_positive"),
            "ttb": {
                "median_s": round(median(ttb), 2) if ttb else None,
                "p95_s": round(ttb[int(0.95 * (len(ttb) - 1))], 2) if ttb else None,
                "max_s": round(ttb[-1], 2) if ttb else None,
            },
            "recent_blocks": [
                {
                    "case_id": c["id"],
                    "key_value": c["key_value"],
                    "rules": c["rules"],
                    "ttb_s": round((c["blocked_at"] - c["first_event_at"]).total_seconds(), 2),
                }
                for c in cs
                if c["blocked_at"]
            ][:10],
            "rules": q("SELECT rule_id, count(*) AS n FROM detections GROUP BY rule_id ORDER BY 1"),
            "actions": q("""SELECT type, result, count(*) AS n FROM actions
                            GROUP BY type, result ORDER BY 1, 2"""),
        }

    @app.get("/api/audit")
    def audit(limit: int = 50) -> list[dict]:
        rows = q(
            "SELECT at, actor, kind, target, detail FROM audit_log ORDER BY at DESC LIMIT %s",
            min(limit, 500),
        )
        return [{**row, "at": iso(row["at"])} for row in rows]

    @app.post("/api/control/mode", status_code=202, dependencies=[Depends(require_token)])
    def set_mode(body: ModeIn, x_bulwark_actor: str = Header("dashboard")) -> dict:
        if body.mode not in MODES:
            raise HTTPException(422, f"mode must be one of {', '.join(MODES)}")
        return send("mode", body.mode, x_bulwark_actor)

    @app.post("/api/control/unblock", status_code=202, dependencies=[Depends(require_token)])
    def unblock(body: TargetIn, x_bulwark_actor: str = Header("dashboard")) -> dict:
        return send("unblock", body.target, x_bulwark_actor)

    @app.post("/api/control/unlock", status_code=202, dependencies=[Depends(require_token)])
    def unlock(body: TargetIn, x_bulwark_actor: str = Header("dashboard")) -> dict:
        return send("unlock", body.target, x_bulwark_actor)

    return app


def _case_out(row: dict) -> dict:
    out = {k: v for k, v in row.items()}
    for k in ("first_event_at", "last_seen", "blocked_at", "closed_at"):
        if k in out:
            out[k] = iso(out[k])
    if row.get("blocked_at") and row.get("first_event_at"):
        out["ttb_s"] = round((row["blocked_at"] - row["first_event_at"]).total_seconds(), 2)
    return out


def _timeline(case: dict, dets: list, decs: list, acts: list) -> list[dict]:
    start = case["first_event_at"]
    steps = [{"at": start, "title": "First attempt", "detail": case["key_value"]}]
    for d in dets:
        steps.append(
            {"at": d["last_seen"], "title": f"{d['rule_id']} fired", "detail": d["summary"]}
        )
    for d in decs:
        steps.append(
            {
                "at": d["created_at"],
                "title": f"Scored {d['score']}",
                "detail": f"verdict: {d['verdict']}",
            }
        )
    for a in acts:
        if a["result"] in ("applied", "dry_run"):
            steps.append(
                {
                    "at": a["at"],
                    "title": a["type"].replace("_", " "),
                    "detail": a["detail"] or a["target"],
                }
            )
    steps.sort(key=lambda x: x["at"])
    return [
        {**x, "at": iso(x["at"]), "offset_s": round((x["at"] - start).total_seconds(), 2)}
        for x in steps
    ]


def _app_factory() -> FastAPI:
    return create_app()
