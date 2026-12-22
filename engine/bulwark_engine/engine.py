"""The detection engine: feeds each AuthEvent through every rule.

Pure and synchronous (no Redis, no clock): give it events, get detections.
runner.py wraps it with Redis; the tests drive it directly.
"""

from __future__ import annotations

import logging
import statistics
from collections import Counter
from dataclasses import dataclass, field

from .detection import Detection
from .events import Event
from .rules import Rule
from .ulid import new_ulid
from .windows import KeyedWindows

log = logging.getLogger("bulwark.engine")

SAMPLE_LIMIT = 20
EXPIRE_EVERY = 1000  # events between sweeps of idle keys


@dataclass
class _Slot:
    rule: Rule
    key_spec: dict
    windows: KeyedWindows
    last_fired: dict[str, float] = field(default_factory=dict)  # key value -> event time


class DetectionEngine:
    def __init__(self, rules: list[Rule]) -> None:
        self.rules = rules
        self._slots = [
            _Slot(rule, spec, KeyedWindows(rule.window_s)) for rule in rules for spec in rule.keys
        ]
        self.events_seen = 0
        self.fired = Counter()
        self.suppressed = Counter()

    @property
    def max_window_s(self) -> float:
        return max(r.window_s for r in self.rules)

    @property
    def max_cooldown_s(self) -> float:
        return max(r.cooldown_s for r in self.rules)

    def restore_cooldown(self, rule_id: str, key_field: str, key_value: str, fired_at: float) -> None:
        """Used after a restart so a recent detection is not repeated."""
        for slot in self._slots:
            if slot.rule.id == rule_id and slot.key_spec["key"] == key_field:
                prev = slot.last_fired.get(key_value, 0.0)
                slot.last_fired[key_value] = max(prev, fired_at)

    def recently_flagged(self, src_ip: str, at: float, within_s: float = 900) -> bool:
        """Did any per-IP rule fire for this IP in the last `within_s` seconds (event time)?"""
        for slot in self._slots:
            if slot.key_spec["key"] == "src_ip":
                last = slot.last_fired.get(src_ip)
                if last is not None and at - last <= within_s:
                    return True
        return False

    def process(self, event: Event, emit: bool = True) -> list[Detection]:
        """Add one event; return the detections it triggers.

        emit=False rebuilds state (windows) without reporting, for replay.
        """
        self.events_seen += 1
        out: list[Detection] = []
        for slot in self._slots:
            key_field = slot.key_spec["key"]
            key_value = str(event.field(key_field))
            slot.windows.add(key_value, event)
            if not emit:
                continue

            window = slot.windows.events(key_value)
            verdict = slot.rule.evaluate(slot.key_spec, window, event)
            if verdict is None:
                continue

            last = slot.last_fired.get(key_value)
            if last is not None and event.ts - last < slot.rule.cooldown_s:
                self.suppressed[slot.rule.id] += 1
                continue

            slot.last_fired[key_value] = event.ts
            det = self._build(slot, key_field, key_value, window, verdict)
            self.fired[slot.rule.id] += 1
            out.append(det)

        if self.events_seen % EXPIRE_EVERY == 0:
            for slot in self._slots:
                slot.windows.expire_idle(event.ts)
        return out

    def _build(self, slot: _Slot, key_field: str, key_value: str, window: list[Event], verdict) -> Detection:
        rule = slot.rule
        hits = verdict.matched
        return Detection(
            detection_id=new_ulid(),
            rule_id=rule.id,
            rule_name=rule.name,
            attack=rule.attack,
            base_score=rule.base_score,
            key_field=key_field,
            key_value=key_value,
            window_s=rule.window_s,
            first_seen=min(e.ts for e in hits),
            last_seen=max(e.ts for e in hits),
            matched=len(hits),
            distinct=verdict.distinct,
            success_ratio=rule.success_ratio(window),
            invalid_ratio=sum(1 for e in hits if e.outcome == "invalid_user") / len(hits),
            rate_per_s=_rate(hits),
            gap_cv=_gap_cv(hits),
            surfaces=sorted({e.surface for e in hits}),
            src_ips=_top(e.src_ip for e in hits),
            usernames=_top(e.username for e in hits),
            sample_event_ids=[e.event_id for e in hits[-SAMPLE_LIMIT:]],
            summary=f"{rule.name}: {verdict.summary} ({key_field}={key_value})",
        )


def _rate(hits: list[Event]) -> float:
    span = hits[-1].ts - hits[0].ts if len(hits) > 1 else 0.0
    return len(hits) / span if span > 0 else float(len(hits))


def _gap_cv(hits: list[Event]) -> float | None:
    """Coefficient of variation of the gaps between attempts.

    A script fires at a steady pace (CV near 0); people are irregular (CV near
    or above 1). None when there are too few gaps to say.
    """
    gaps = [b.ts - a.ts for a, b in zip(hits, hits[1:])]
    if len(gaps) < 3:
        return None
    mean = statistics.fmean(gaps)
    if mean <= 0:
        return 0.0
    return statistics.pstdev(gaps) / mean


def _top(values, limit: int = SAMPLE_LIMIT) -> list[str]:
    """Most frequent first, capped."""
    return [v for v, _ in Counter(values).most_common(limit)]
