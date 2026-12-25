# ADR 0008: Old evidence never leads to a ban

- Status: accepted
- Date: 2026-12-25

## Context

After the lab sat stopped for several hours and came back up, the engine
processed a backlog of events from that morning as if they were live. The
scorer scored the resulting detections and the responder banned six IPs for
attacks that had ended hours earlier. Warm-up replay was already silent
(`emit=False`); the leak was the normal catch-up path, which treats every
undelivered event as new.

In production the same thing would happen after any outage of the engine or
a Redis restore from an older snapshot: a burst of bans and alerts for stale
attacks, some on addresses that may since belong to someone else.

## Decision

Two independent guards, so neither alone has to be right:

- **Engine:** an event older than `MAX_EVENT_AGE_S` (default 300 s) still goes
  into the rule windows, so a live attack that straddles the outage is still
  caught, but it never raises a detection on its own.
- **Responder:** decisions now carry `evidence_last_seen` (the detection's
  last event). If that is older than `MAX_EVIDENCE_AGE` (default 10 min), the
  responder records each action as `skipped: stale evidence` and does
  nothing. No ban, no lock, no alert.

## Consequences

- Tested in the engine (a backlog of hour-old events produces no detection;
  the test fails without the guard), in the responder (stale decision is
  skipped, fresh one is applied), and live: 15 two-hour-old attack events
  injected while the engine was stopped gave 0 detections and 0 bans.
- An attack that happened during an outage is not punished after it. That is
  the intended trade: the case store still has its events, and the next
  attempt from the same source is caught normally.
