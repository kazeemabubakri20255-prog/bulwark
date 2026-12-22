# ADR 0003: Event-time sliding windows in memory, rebuilt from the stream

- Status: accepted
- Date: 2026-12-22
- Phase: 2

## Context

Every rule (R1–R7) asks a question about a time window: "10 failures from
this IP in the last 60 s?", "5 IPs against this account in 10 min?". The
design first proposed keeping these windows in Redis sorted sets.

Two things matter more than where the windows live:

1. **Which clock.** If windows use wall-clock time, a delayed batch or a
   replay gives different answers than live traffic, and tests depend on
   timing. If they use the time in each event, the same events always give
   the same detections.
2. **Surviving a restart.** An engine that forgets its windows on restart
   misses an attack that was 9 failures in when it went down.

## Decision

- Windows use **event time** (`ts` of each AuthEvent). Late events are
  inserted in order. Cooldowns use event time as well.
- Windows live **in the engine's memory** (per rule, per key, sorted lists
  with eviction, idle keys swept every 1,000 events).
- On start, the runner **replays the last <longest window> (1 h)** of
  `bulwark:auth` without emitting, then **restores cooldowns** from the last
  <longest cooldown> of `bulwark:detections`. It reads through a Redis
  consumer group, so unacknowledged events are re-delivered after a crash.

## Consequences

- Detection is deterministic: the offline scenario tests (S1–S8) and the
  live lab produce the same rule firings.
- Tests prove restart safety against a real Redis: after a restart the
  10th failure still fires R1, and an attack already reported is not
  reported again (`engine/tests/test_runner.py`).
- One engine instance. Scaling out later means partitioning the stream by
  key (IP or username), which the per-key design already allows.
- Memory grows with distinct keys in the last hour. That is fine at lab and
  small-server scale; the sweep keeps idle keys from piling up.
