# ADR 0001: Push logs with a shipper instead of tailing files in Vector

- Status: accepted
- Date: 2026-12-22
- Phase: 1

## Context

Bulwark must react in seconds. The first design had Vector's `file` source
tail the targets' log files directly.

Measuring it in the lab showed log-line-to-stored latency of **4–8 s, with
spikes near 10 s**. The cause is in Vector's file watcher: a file that has not
produced data for 10 seconds is only re-checked every 10 seconds
(`should_read()` in `file_source/file_watcher`, hardcoded, no config option).
So the first lines of a new attack against a quiet host arrive late, which
is exactly the moment that matters.

## Decision

Split collection into the standard two tiers:

1. **Shipper (rsyslog, one per host):** `imfile` in inotify mode picks up each
   line the moment it is written and forwards it over TCP as
   `{"tag": "...", "line": "..."}`. File offsets are saved to disk, and a
   disk-assisted queue holds lines while the collector is down.
2. **Collector (Vector):** a `socket` source receives the lines, and the same
   unit-tested VRL parsers turn them into AuthEvents.

## Consequences

- Measured latency after the change: **median 0.32 s, max 0.51 s**, including
  after 12 s of idle time (`make smoke` checks p95 < 2 s on every run).
- The smoke test stops the collector mid-attack and confirms every event
  sent during the outage arrives after restart.
- One more container, and rsyslog configuration to maintain.
- Events held in Vector's memory buffer at the instant Vector crashes can
  still be lost. Acceptable for v1; revisit if the evaluation shows gaps.
