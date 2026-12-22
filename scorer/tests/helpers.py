from pathlib import Path

from bulwark_scorer.enrichment import IpIntel
from bulwark_scorer.scoring import Context, ScoringConfig, score_detection

ROOT = Path(__file__).resolve().parents[2]
CFG = ScoringConfig.load(ROOT / "scorer" / "config" / "scoring.yaml")

_n = 0


def det(
    rule_id="R1",
    rule_name="fast-bruteforce",
    base=40,
    key_field="src_ip",
    key_value="203.0.113.10",
    **kw,
):
    global _n
    _n += 1
    d = {
        "detection_id": f"d{_n}",
        "rule_id": rule_id,
        "rule_name": rule_name,
        "base_score": base,
        "key_field": key_field,
        "key_value": key_value,
        "summary": f"{rule_name}: evidence ({key_field}={key_value})",
        "first_seen": "2027-01-15T08:00:00.000Z",
        "last_seen": "2027-01-15T08:00:05.000Z",
        "usernames": ["alice"],
        "src_ips": [key_value] if key_field == "src_ip" else [],
        "success_ratio": 0.0,
        "invalid_ratio": 0.0,
        "rate_per_s": 0.1,
        "gap_cv": None,
    }
    d.update(kw)
    return d


def intel(ip="203.0.113.10", **kw):
    return IpIntel(ip=ip, **kw)


def score(d, i=None, others=(), known_good=False, cfg=CFG):
    ctx = Context(
        intel=i or intel(d["key_value"] if d["key_field"] == "src_ip" else "0.0.0.0"),
        other_rules_recent=set(others),
        known_good=known_good,
    )
    return score_detection(d, ctx, cfg, decision_id="x")
