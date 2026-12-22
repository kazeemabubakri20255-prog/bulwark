"""Detection rules, loaded from YAML (engine/rules/*.yaml).

Three rule types cover R1-R7:

- count:    N matching events for one key inside the window
            (R1 fast brute force, R2 slow brute force)
- distinct: N distinct values of a field for one key inside the window
            (R3 spray, R4 distributed, R5 stuffing, R7 enumeration)
- sequence: a success that follows a burst of failures
            (R6 login after attack)

Each rule only *evaluates* a window; the engine owns the windows,
cooldowns and IDs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .events import Event

_DURATION = re.compile(r"^(\d+(?:\.\d+)?)(ms|s|m|h)$")
_UNIT = {"ms": 0.001, "s": 1, "m": 60, "h": 3600}
EVENT_FIELDS = {"surface", "src_ip", "username", "user_exists", "outcome", "target_host"}
KEY_FIELDS = {"src_ip", "username"}


class RuleError(ValueError):
    pass


def parse_duration(value: Any) -> float:
    if isinstance(value, (int, float)):
        return float(value)
    m = _DURATION.match(str(value).strip())
    if not m:
        raise RuleError(f"bad duration {value!r} (use e.g. 60s, 10m, 1h)")
    return float(m.group(1)) * _UNIT[m.group(2)]


@dataclass(frozen=True)
class Match:
    """Field -> allowed values. Empty = matches everything."""

    conditions: dict[str, frozenset]

    @classmethod
    def parse(cls, raw: dict | None, where: str) -> "Match":
        raw = raw or {}
        conds = {}
        for name, allowed in raw.items():
            if name not in EVENT_FIELDS:
                raise RuleError(f"{where}: unknown event field {name!r}")
            values = allowed if isinstance(allowed, list) else [allowed]
            conds[name] = frozenset(values)
        return cls(conds)

    def __call__(self, e: Event) -> bool:
        return all(e.field(f) in allowed for f, allowed in self.conditions.items())


@dataclass(frozen=True)
class Verdict:
    """What a rule saw when it fired."""

    matched: list[Event]
    distinct: int | None = None
    summary: str = ""


@dataclass
class Rule:
    id: str
    name: str
    description: str
    attack: str
    type: str
    window_s: float
    cooldown_s: float
    base_score: int
    keys: list[dict]  # [{"key": "src_ip", ...per-key options}]
    match: Match
    threshold: int = 0
    distinct_field: str | None = None
    max_attempts_per_value: int | None = None
    max_success_ratio: float | None = None
    trigger: Match | None = None
    source: str = ""
    extra: dict = field(default_factory=dict)

    # ---------- evaluation (window = all events for this key, oldest first) ----------

    def success_ratio(self, window: list[Event]) -> float:
        if not window:
            return 0.0
        return sum(1 for e in window if e.outcome == "success") / len(window)

    def evaluate(self, key_spec: dict, window: list[Event], newest: Event) -> Verdict | None:
        if self.max_success_ratio is not None and self.success_ratio(window) > self.max_success_ratio:
            return None  # mostly successful logins: looks like real users, not an attack
        if self.type == "count":
            return self._count(window)
        if self.type == "distinct":
            return self._distinct(window)
        if self.type == "sequence":
            return self._sequence(key_spec, window, newest)
        raise RuleError(f"{self.id}: unknown type {self.type}")

    def _count(self, window: list[Event]) -> Verdict | None:
        hits = [e for e in window if self.match(e)]
        if len(hits) >= self.threshold:
            return Verdict(hits, summary=f"{len(hits)} matching attempts in {self.window_s:g}s")
        return None

    def _distinct(self, window: list[Event]) -> Verdict | None:
        hits = [e for e in window if self.match(e)]
        per_value: dict[str, int] = {}
        for e in hits:
            v = str(e.field(self.distinct_field))
            per_value[v] = per_value.get(v, 0) + 1
        if self.max_attempts_per_value is not None:
            qualifying = {v for v, n in per_value.items() if n <= self.max_attempts_per_value}
            hits = [e for e in hits if str(e.field(self.distinct_field)) in qualifying]
        else:
            qualifying = set(per_value)
        if len(qualifying) >= self.threshold:
            return Verdict(
                hits,
                distinct=len(qualifying),
                summary=f"{len(qualifying)} distinct {self.distinct_field} values in {self.window_s:g}s",
            )
        return None

    def _sequence(self, key_spec: dict, window: list[Event], newest: Event) -> Verdict | None:
        if self.trigger is None or not self.trigger(newest):
            return None
        prior = [e for e in window if e.ts <= newest.ts and e is not newest and self.match(e)]
        if len(prior) < key_spec.get("min_prior", 1):
            return None
        need = key_spec.get("min_prior_distinct")
        if need:
            distinct = len({str(e.field(need["field"])) for e in prior})
            if distinct < need["count"]:
                return None
        return Verdict(
            prior + [newest],
            summary=f"success after {len(prior)} failures in {self.window_s:g}s",
        )


REQUIRED = {"id", "name", "attack", "type", "window", "cooldown", "base_score"}


def load_rule(raw: dict, source: str = "") -> Rule:
    missing = REQUIRED - raw.keys()
    if missing:
        raise RuleError(f"{source}: missing {sorted(missing)}")
    rid = str(raw["id"])
    rtype = raw["type"]
    if rtype not in {"count", "distinct", "sequence"}:
        raise RuleError(f"{rid}: type must be count, distinct or sequence")

    if "keys" in raw:
        keys = [dict(k) for k in raw["keys"]]
    elif "key" in raw:
        keys = [{"key": raw["key"]}]
    else:
        raise RuleError(f"{rid}: needs key or keys")
    for k in keys:
        if k.get("key") not in KEY_FIELDS:
            raise RuleError(f"{rid}: key must be one of {sorted(KEY_FIELDS)}")

    base = int(raw["base_score"])
    if not 0 <= base <= 100:
        raise RuleError(f"{rid}: base_score must be 0-100")

    rule = Rule(
        id=rid,
        name=str(raw["name"]),
        description=str(raw.get("description", "")).strip(),
        attack=str(raw["attack"]),
        type=rtype,
        window_s=parse_duration(raw["window"]),
        cooldown_s=parse_duration(raw["cooldown"]),
        base_score=base,
        keys=keys,
        match=Match.parse(raw.get("match"), rid),
        threshold=int(raw.get("threshold", 0)),
        distinct_field=raw.get("distinct"),
        max_attempts_per_value=raw.get("max_attempts_per_value"),
        max_success_ratio=(raw.get("guards") or {}).get("max_success_ratio"),
        trigger=Match.parse(raw["trigger"], rid) if "trigger" in raw else None,
        source=source,
    )
    if rtype in {"count", "distinct"} and rule.threshold < 1:
        raise RuleError(f"{rid}: threshold must be at least 1")
    if rtype == "distinct" and rule.distinct_field not in EVENT_FIELDS:
        raise RuleError(f"{rid}: distinct must name an event field")
    if rtype == "sequence" and rule.trigger is None:
        raise RuleError(f"{rid}: sequence rules need a trigger")
    return rule


def load_rules(directory: str | Path) -> list[Rule]:
    rules = []
    for path in sorted(Path(directory).glob("*.yaml")):
        rules.append(load_rule(yaml.safe_load(path.read_text()), source=path.name))
    ids = [r.id for r in rules]
    if len(ids) != len(set(ids)):
        raise RuleError(f"duplicate rule ids in {directory}: {ids}")
    if not rules:
        raise RuleError(f"no rules found in {directory}")
    return rules
