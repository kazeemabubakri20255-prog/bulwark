from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime


def iso(ts: float) -> str:
    return (
        datetime.fromtimestamp(ts, tz=UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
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
    matched: int
    distinct: int | None = None
    success_ratio: float = 0.0
    invalid_ratio: float = 0.0
    rate_per_s: float = 0.0
    gap_cv: float | None = None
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
        d["invalid_ratio"] = round(self.invalid_ratio, 3)
        d["rate_per_s"] = round(self.rate_per_s, 3)
        d["gap_cv"] = None if self.gap_cv is None else round(self.gap_cv, 3)
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), separators=(",", ":"))
