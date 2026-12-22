"""Ingest: the schema gate between the collector and the rest of Bulwark.

Vector POSTs newline-delimited JSON. Each line is validated as an AuthEvent,
stamped with a ULID and appended to the Redis stream `bulwark:auth`.
Lines that fail validation go to `bulwark:deadletter` instead of being lost,
and the request still returns 200 so the collector does not retry bad data
forever. Only a storage failure returns 5xx (the collector then retries).
"""

from __future__ import annotations

import hmac
import json
import logging
import os
from contextlib import asynccontextmanager
from dataclasses import dataclass, field

from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import ValidationError

from .models import AuthEvent
from .sink import EventSink, MemorySink, RedisStreamSink
from .ulid import new_ulid

log = logging.getLogger("bulwark.ingest")

MAX_BODY_BYTES = 5 * 1024 * 1024


@dataclass
class Counters:
    accepted: int = 0
    rejected: int = 0
    by_surface: dict[str, int] = field(default_factory=dict)


def split_body(body: bytes) -> list[str]:
    """Accepts NDJSON or a JSON array of objects."""
    text = body.decode("utf-8", errors="replace").strip()
    if not text:
        return []
    if text.startswith("["):
        try:
            items = json.loads(text)
        except json.JSONDecodeError:
            return [text]
        if isinstance(items, list):
            return [json.dumps(item) for item in items]
    return [line for line in text.splitlines() if line.strip()]


def create_app(sink: EventSink | None = None, token: str | None = None) -> FastAPI:
    token = token if token is not None else os.environ.get("INGEST_TOKEN", "")
    counters = Counters()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if sink is None:
            app.state.sink = RedisStreamSink(os.environ.get("REDIS_URL", "redis://redis:6379/0"))
        else:
            app.state.sink = sink
        yield
        close = getattr(app.state.sink, "close", None)
        if close:
            await close()

    app = FastAPI(title="Bulwark ingest", lifespan=lifespan, docs_url=None, redoc_url=None)
    app.state.counters = counters

    def authorize(authorization: str | None) -> None:
        if not token:
            return
        expected = f"Bearer {token}"
        if not authorization or not hmac.compare_digest(authorization, expected):
            raise HTTPException(status_code=401, detail="missing or wrong ingest token")

    @app.get("/healthz")
    async def healthz(request: Request) -> dict[str, object]:
        ok = await request.app.state.sink.ping()
        if not ok:
            raise HTTPException(status_code=503, detail="event store unreachable")
        return {"status": "ok"}

    @app.get("/v1/stats")
    async def stats(authorization: str | None = Header(default=None)) -> dict[str, object]:
        authorize(authorization)
        return {
            "accepted": counters.accepted,
            "rejected": counters.rejected,
            "by_surface": counters.by_surface,
        }

    @app.post("/v1/events")
    async def ingest(
        request: Request, authorization: str | None = Header(default=None)
    ) -> dict[str, int]:
        authorize(authorization)
        body = await request.body()
        if len(body) > MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="batch too large")

        store: EventSink = request.app.state.sink
        good: list[str] = []
        rejected = 0
        for line in split_body(body):
            try:
                event = AuthEvent.model_validate_json(line).with_id(new_ulid())
            except ValidationError as exc:
                rejected += 1
                await store.dead_letter(line, exc.json(include_url=False))
                continue
            good.append(event.model_dump_json(exclude_none=True))
            counters.by_surface[event.surface] = counters.by_surface.get(event.surface, 0) + 1

        try:
            await store.publish(good)
        except Exception as exc:  # storage down: let the collector retry the batch
            log.exception("publish failed")
            raise HTTPException(status_code=503, detail="event store unavailable") from exc

        counters.accepted += len(good)
        counters.rejected += rejected
        return {"accepted": len(good), "rejected": rejected}

    return app


def _app_factory() -> FastAPI:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"))
    return create_app()


__all__ = ["create_app", "split_body", "MemorySink"]
