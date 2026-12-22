# ADR 0002: Put a schema gate (ingest service) in front of Redis Streams

- Status: accepted
- Date: 2026-12-22
- Phase: 1

## Context

The design puts AuthEvents on Redis Streams so that several consumers
(detection engine, dashboard live feed, evaluation) can read the same events
and replay them. Vector's `redis` sink only supports lists and pub/sub
channels, not streams (`XADD`).

Separately, every rule downstream trusts the event shape. A parser bug that
emits a wrong field or a malformed IP should be caught at one place, not
cause odd behaviour in detection.

## Decision

Vector sends batches to a small **ingest** service (FastAPI) over HTTP. For
each line, ingest:

1. validates it against `AuthEvent` (Pydantic, kept identical to
   `schemas/auth_event.schema.json` by a parity test);
2. normalises it (UTC timestamps, canonical IP text);
3. stamps a ULID `event_id` (sortable by time; its embedded time gives
   ingest latency for free);
4. `XADD`s it to `bulwark:auth`, or to `bulwark:deadletter` with the
   validation error if it fails.

Bad lines return 200 (they are dead-lettered, not retried forever); only a
storage failure returns 503 so Vector retries the batch. The endpoint
requires a bearer token.

## Consequences

- Malformed data cannot reach detection; it is kept, with its error, for
  debugging.
- Unknown fields are rejected, so a bug cannot leak extra data (such as a
  password) downstream. A test checks this.
- One extra hop (about a millisecond on the lab network).
