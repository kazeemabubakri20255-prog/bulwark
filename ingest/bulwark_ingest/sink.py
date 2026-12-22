"""Where validated events go. Redis Streams in the lab, a list in tests."""

from __future__ import annotations

from typing import Protocol

STREAM_EVENTS = "bulwark:auth"
STREAM_DEADLETTER = "bulwark:deadletter"


class EventSink(Protocol):
    async def publish(self, events: list[str]) -> None: ...
    async def dead_letter(self, payload: str, error: str) -> None: ...
    async def ping(self) -> bool: ...


class RedisStreamSink:
    """XADD each event into a capped stream that many consumers can read."""

    def __init__(self, url: str, maxlen: int = 200_000) -> None:
        import redis.asyncio as redis  # imported here so tests need no Redis

        self._redis = redis.from_url(url, decode_responses=True)
        self._maxlen = maxlen

    async def publish(self, events: list[str]) -> None:
        if not events:
            return
        async with self._redis.pipeline(transaction=False) as pipe:
            for event in events:
                pipe.xadd(STREAM_EVENTS, {"event": event}, maxlen=self._maxlen, approximate=True)
            await pipe.execute()

    async def dead_letter(self, payload: str, error: str) -> None:
        await self._redis.xadd(
            STREAM_DEADLETTER,
            {"payload": payload[:4096], "error": error[:1024]},
            maxlen=10_000,
            approximate=True,
        )

    async def ping(self) -> bool:
        try:
            return bool(await self._redis.ping())
        except Exception:  # noqa: BLE001 - health check reports, never raises
            return False

    async def close(self) -> None:
        await self._redis.aclose()


class MemorySink:
    """In-process sink for tests."""

    def __init__(self) -> None:
        self.events: list[str] = []
        self.dead: list[tuple[str, str]] = []

    async def publish(self, events: list[str]) -> None:
        self.events.extend(events)

    async def dead_letter(self, payload: str, error: str) -> None:
        self.dead.append((payload, error))

    async def ping(self) -> bool:
        return True
