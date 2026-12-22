"""AuthEvent as the engine sees it: already validated by ingest."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime


def parse_ts(value: str) -> float:
    """RFC 3339 'Z' timestamp -> epoch seconds."""
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


@dataclass(frozen=True, slots=True)
class Event:
    event_id: str
    ts: float  # epoch seconds, event time (when the attempt happened)
    surface: str
    src_ip: str
    username: str
    user_exists: bool
    outcome: str
    target_host: str

    @classmethod
    def from_dict(cls, d: dict) -> "Event":
        return cls(
            event_id=d.get("event_id", ""),
            ts=parse_ts(d["ts"]),
            surface=d["surface"],
            src_ip=d["src_ip"],
            username=d["username"],
            user_exists=bool(d["user_exists"]),
            outcome=d["outcome"],
            target_host=d.get("target_host", ""),
        )

    @classmethod
    def from_json(cls, raw: str) -> "Event":
        return cls.from_dict(json.loads(raw))

    def field(self, name: str):
        return getattr(self, name)
