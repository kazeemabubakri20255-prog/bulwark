"""AuthEvent: the one shape every Bulwark component agrees on.

Mirrors schemas/auth_event.schema.json. tests/test_schema_parity.py fails
if the two drift apart.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_serializer, field_validator

Surface = Literal["ssh", "web", "api"]
Outcome = Literal["success", "failure", "invalid_user"]
Method = Literal["password", "publickey", "token"]


class AuthEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: str | None = None
    ts: datetime
    surface: Surface
    src_ip: str
    src_port: int | None = Field(default=None, ge=0, le=65535)
    username: str = Field(max_length=128)
    user_exists: bool
    outcome: Outcome
    method: Method
    user_agent: str | None = Field(default=None, max_length=256)
    target_host: str = Field(min_length=1)
    path: str | None = None
    raw: str | None = Field(default=None, max_length=2048)

    @field_validator("ts")
    @classmethod
    def _utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("ts must include a timezone (use UTC, e.g. 2026-12-22T10:00:00.000Z)")
        return value.astimezone(timezone.utc)

    @field_validator("src_ip")
    @classmethod
    def _ip(cls, value: str) -> str:
        # Normalises the text form too (e.g. IPv6 compression).
        return str(ipaddress.ip_address(value))

    @field_serializer("ts")
    def _ts_out(self, value: datetime) -> str:
        return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")

    def with_id(self, event_id: str) -> "AuthEvent":
        return self.model_copy(update={"event_id": event_id})
