"""Event-time sliding windows, one per key (an IP, a username...).

Windows run on *event* time, not wall-clock time. That makes detection
deterministic: replaying the same events always gives the same detections,
which is what lets the tests (and a restarted engine) be trusted.
"""

from __future__ import annotations

from bisect import insort
from collections import defaultdict
from typing import Iterator

from .events import Event


class KeyedWindows:
    def __init__(self, width_s: float) -> None:
        self.width_s = width_s
        self._by_key: dict[str, list[tuple[float, str, Event]]] = defaultdict(list)

    def add(self, key: str, event: Event) -> None:
        bucket = self._by_key[key]
        # Kept sorted by time, so a slightly late event lands in its place.
        insort(bucket, (event.ts, event.event_id, event))
        self._evict(key)

    def _evict(self, key: str) -> None:
        bucket = self._by_key[key]
        if not bucket:
            return
        cutoff = bucket[-1][0] - self.width_s
        drop = 0
        while drop < len(bucket) and bucket[drop][0] < cutoff:
            drop += 1
        if drop:
            del bucket[:drop]

    def events(self, key: str) -> list[Event]:
        return [item[2] for item in self._by_key.get(key, ())]

    def keys(self) -> Iterator[str]:
        return iter(list(self._by_key))

    def expire_idle(self, now_event_ts: float) -> int:
        """Forget keys whose newest event fell out of the window (keeps memory flat)."""
        stale = [k for k, b in self._by_key.items() if not b or b[-1][0] < now_event_ts - self.width_s]
        for k in stale:
            del self._by_key[k]
        return len(stale)

    def __len__(self) -> int:
        return len(self._by_key)
