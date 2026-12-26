# ADR 0010: Pre-blocking known-bad IPs is opt-in

- Status: accepted
- Date: 2026-12-26

## Context

By default Bulwark only acts on IPs that are actually attacking in the logs. A
rule has to fire first; reputation (the intel file, AbuseIPDB) only adds points
to that detection's score and never bans on its own. The reasoning is in the
scoring section of the README: reputation data is imperfect, addresses get
recycled, and a flagged IP is often a shared NAT or VPN with ordinary users
behind it, so a listed IP should make a real signal stronger, not stand in for
one.

Some operators still want the opposite trade-off: ban IPs from a threat feed
before they ever reach the login, accepting the false-positive risk in exchange
for never giving a known-bad host a first attempt.

## Decision

Add an optional `preblock` component, off by default (`PREBLOCK_ENABLED=0`). When
on, it reads a feed of individual known-bad IPs (a local file, or the AbuseIPDB
blacklist when `ABUSEIPDB_API_KEY` is set) and, for each one above the
confidence floor, emits the same signed block decision the scorer emits, with
`rule_id=FEED` and no event evidence.

It does not ban anything itself. The responder stays the only thing that touches
the firewall, and every existing guard still applies: the signature check, the
allowlist, reserved and private IPs, the circuit breaker, the mode
(enforce/dry-run/paused) and the audit trail. A feed decision carries no
`evidence_last_seen`, so the stale-evidence guard (ADR 0008) skips it rather
than rejecting it.

Guards specific to the feeder, to keep the blast radius small:

- `PREBLOCK_MIN_CONFIDENCE` (default 95): only very high-confidence entries.
- `PREBLOCK_HOSTING_ONLY` (default on): only hosting/VPS IPs, the ones least
  likely to carry real users. Feed entries with unknown hosting are skipped
  while this is on.
- `PREBLOCK_MAX_PER_RUN` (default 20): a cap so a large feed cannot flood the
  breaker; the rest are picked up on later runs.
- IPs already banned are skipped, so bans are not re-emitted every cycle.

## Consequences

- Off by default, Bulwark's behaviour is unchanged: evidence first, reputation
  as support.
- On, a known-bad hosting IP is banned on sight, and the case file records why
  ("on a threat feed at NN% confidence"), so a reviewer can tell feed bans from
  attack bans and release any of them.
- The false positives this risks are real, which is why it is opt-in, floored
  high, hosting-only, and capped.
