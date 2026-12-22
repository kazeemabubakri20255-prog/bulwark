"""A Detection: one rule firing for one key, with the evidence behind it."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone


def iso(ts: float) -> str:
    return (
        datetime.fromtimestamp(ts, tz=timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


@dataclass
class Detection:
    detection_id: str
    rule_id: str
    rule_name: str
    attack: str
    base_score: int
    key_field: str
    key_value: str
    window_s: float
    first_seen: float
    last_seen: float
    matched: int  # events that matched the rule in the window
    distinct: int | None = None  # distinct values, for distinct rules
    success_ratio: float = 0.0  # successes / all attempts for this key in the window
    surfaces: list[str] = field(default_factory=list)
    src_ips: list[str] = field(default_factory=list)
    usernames: list[str] = field(default_factory=list)
    sample_event_ids: list[str] = field(default_factory=list)
    summary: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["first_seen"] = iso(self.first_seen)
        d["last_seen"] = iso(self.last_seen)
        d["success_ratio"] = round(self.success_ratio, 3)
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), separators=(",", ":"))
