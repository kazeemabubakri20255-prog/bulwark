"""Triage: turn a detection plus what we know about the source into a
0-100 score, a verdict and actions, with one written reason per point.

Pure function: no Redis, no network. runner.py gathers the context.

    score = clamp(base_score(rule) + sum(evidence points), 0, 100)

Verdicts: >= block threshold -> block; >= escalate -> escalate; else log.
Allowlisted IPs are always ignored.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

import yaml

from .enrichment import IpIntel

SCORER_VERSION = "3.0"
_DUR = re.compile(r"^(\d+)([smhd])$")
_UNIT = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def duration_s(value) -> float:
    if isinstance(value, (int, float)):
        return float(value)
    m = _DUR.match(str(value))
    if not m:
        raise ValueError(f"bad duration {value!r}")
    return int(m.group(1)) * _UNIT[m.group(2)]


@dataclass(frozen=True)
class ScoringConfig:
    block: int
    escalate: int
    points: dict
    always_escalate: frozenset
    lock_account: frozenset

    @classmethod
    def load(cls, path: str | Path) -> "ScoringConfig":
        raw = yaml.safe_load(Path(path).read_text())
        t = raw["thresholds"]
        if not 0 < t["escalate"] < t["block"] <= 100:
            raise ValueError("thresholds must satisfy 0 < escalate < block <= 100")
        rules = raw.get("rules", {})
        return cls(
            block=t["block"],
            escalate=t["escalate"],
            points=raw["points"],
            always_escalate=frozenset(rules.get("always_escalate", [])),
            lock_account=frozenset(rules.get("lock_account", [])),
        )

    @property
    def correlation_window_s(self) -> float:
        return duration_s(self.points["correlated_rules"]["window"])

    @property
    def known_good_window_s(self) -> float:
        return duration_s(self.points["known_good_login"]["within"])


@dataclass
class Context:
    """Facts the runner looked up for this detection."""

    intel: IpIntel
    other_rules_recent: set[str] = field(default_factory=set)  # other rules on this IP, last hour
    known_good: bool = False  # a targeted user logged in cleanly from this IP recently


@dataclass
class Decision:
    decision_id: str
    detection_id: str
    rule_id: str
    rule_name: str
    key_field: str
    key_value: str
    base_score: int
    score: int
    verdict: str  # block | escalate | log | ignore
    actions: list[dict]
    reasons: list[dict]
    intel: dict
    summary: str
    scorer_version: str = SCORER_VERSION

    def to_json(self) -> str:
        return json.dumps(asdict(self), separators=(",", ":"))


def score_detection(det: dict, ctx: Context, cfg: ScoringConfig, decision_id: str = "") -> Decision:
    p = cfg.points
    reasons: list[dict] = []

    def add(points: int, why: str) -> None:
        reasons.append({"points": points, "reason": why})

    intel = ctx.intel
    rule_id = det["rule_id"]
    by_ip = det["key_field"] == "src_ip"
    add(det["base_score"], f"{rule_id} {det['rule_name']} fired: {det['summary'].split(': ', 1)[-1]}")

    if intel.scope == "allowlisted":
        add(0, f"{intel.ip} is on the allowlist: never blocked")
        return _decide(det, cfg, reasons, intel, decision_id, forced="ignore")

    # --- who is the source ---
    conf = intel.abuse_confidence
    if conf is not None and conf >= p["abuse_high"]["min_confidence"]:
        add(p["abuse_high"]["points"], f"reputation: abuse confidence {conf}%")
    elif conf is not None and conf >= p["abuse_medium"]["min_confidence"]:
        add(p["abuse_medium"]["points"], f"reputation: abuse confidence {conf}%")
    if intel.is_tor:
        add(p["tor_exit"]["points"], "source is a Tor exit node")
    if intel.hosting:
        org = f" ({intel.as_org})" if intel.as_org else ""
        add(p["hosting_asn"]["points"], f"source is a hosting/VPS network{org}, not a home ISP")

    # --- how the attempts looked ---
    if det.get("invalid_ratio", 0) > p["mostly_invalid_users"]["min_ratio"]:
        add(p["mostly_invalid_users"]["points"], f"{det['invalid_ratio']:.0%} of usernames tried do not exist")
    common = sorted(set(det.get("usernames", [])) & set(p["common_target_names"]["names"]))
    if common:
        add(p["common_target_names"]["points"], f"targets common attack usernames: {', '.join(common)}")
    mt = p["machine_timing"]
    cv = det.get("gap_cv")
    if det.get("rate_per_s", 0) >= mt["min_rate_per_s"] and cv is not None and cv <= mt["max_gap_cv"]:
        add(mt["points"], f"machine-like timing: {det['rate_per_s']:.1f} tries/s at a steady pace")

    # --- what else we know ---
    others = sorted(ctx.other_rules_recent - {rule_id})
    if others:
        cr = p["correlated_rules"]
        pts = min(cr["max"], cr["per_rule"] * len(others))
        add(pts, f"other rules fired for this source in the last hour: {', '.join(others)}")
    if ctx.known_good and rule_id not in cfg.lock_account:
        add(p["known_good_login"]["points"], "this user logged in cleanly from this IP in the last 7 days")
    if intel.shared_nat and det.get("success_ratio", 0) >= p["shared_nat"]["min_success_ratio"]:
        add(p["shared_nat"]["points"], f"known shared NAT with {det['success_ratio']:.0%} successful logins")

    if not by_ip:
        add(0, f"keyed on {det['key_field']}={det['key_value']}: no single IP to block, a human decides")
    return _decide(det, cfg, reasons, intel, decision_id)


def _decide(det, cfg, reasons, intel: IpIntel, decision_id: str, forced: str | None = None) -> Decision:
    score = max(0, min(100, sum(r["points"] for r in reasons)))
    rule_id = det["rule_id"]
    by_ip = det["key_field"] == "src_ip"
    actions: list[dict] = []

    if forced:
        verdict = forced
    elif score >= cfg.block and by_ip:
        verdict = "block"
    elif score >= cfg.escalate or rule_id in cfg.always_escalate:
        verdict = "escalate"
    else:
        verdict = "log"
    if not by_ip and verdict == "block":
        verdict = "escalate"

    if verdict == "block":
        actions.append({"type": "block_ip", "target": det["key_value"]})
    if rule_id in cfg.lock_account and score >= cfg.block and verdict != "ignore":
        account = det["key_value"] if not by_ip else (det.get("usernames") or [None])[0]
        if account:
            actions.append({"type": "lock_account", "target": account})
    if verdict in ("block", "escalate"):
        actions.append({"type": "notify", "target": "telegram"})

    summary = f"{verdict.upper()} {det['key_field']}={det['key_value']} score {score}: {rule_id} {det['rule_name']}"
    return Decision(
        decision_id=decision_id,
        detection_id=det["detection_id"],
        rule_id=rule_id,
        rule_name=det["rule_name"],
        key_field=det["key_field"],
        key_value=det["key_value"],
        base_score=det["base_score"],
        score=score,
        verdict=verdict,
        actions=actions,
        reasons=reasons,
        intel=intel.to_dict(),
        summary=summary,
    )
