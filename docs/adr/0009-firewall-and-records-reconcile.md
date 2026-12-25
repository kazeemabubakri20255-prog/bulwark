# ADR 0009: The firewall and the ban records are reconciled

- Status: accepted
- Date: 2026-12-25

## Context

A ban lives in two places: the nftables set on the edge (what actually drops
packets) and the Redis hash `bulwark:bans:active` plus the per-IP ban history
(what the dashboard shows, what the ladder counts, what `ctl unblock` and the
Release button act on).

The responder bans on the firewall first, then saves the record. If the save
failed, it only logged a warning. The attacker was still blocked, but:

- the ban was missing from the dashboard, so nobody could see or release it;
- the history had no entry, so a repeat offender restarted at 1 h instead of
  moving to 24 h and 7 days.

The opposite drift is possible too: an edge restart or a flushed ruleset
empties the set while the records still say the IPs are banned. The dashboard
then shows bans that no longer exist.

## Decision

- **Retry, then alert.** Saving a ban is retried three times. If it still
  fails, the action is recorded as `applied` with `not saved to state` in its
  detail, and an urgent system alert says so.
- **Reconcile.** At startup and every `RECONCILE_EVERY` (default 2 min) the
  responder lists both sets (`nft -j list set`) and compares them with the
  records:
  - on the firewall, not recorded: save the record for the time the ban has
    left;
  - recorded and still current, not on the firewall: in enforce mode, put the
    ban back for the time it has left. In dry-run and paused it records
    `skipped` and does nothing, since both modes mean no new firewall changes.
    A restored ban is not a new ban, so it does not move the IP up the ladder;
  - recorded but now allowlisted or otherwise refused: clear the record, never
    ban.
- Every repair is an audit action of type `reconcile` and one system alert
  per pass. A pass where both sides agree is silent.

Release and `ctl unblock` delete both the firewall entry and the record, so
reconcile cannot undo a human's decision. Expired records are ignored: the
kernel already dropped those bans.

## Consequences

- Drift lasts at most one reconcile interval, and someone is told about it.
- The responder needs permission to list the sets, which it already has to
  add and delete elements.
- If Redis is down for a long time, bans still go in and still expire on the
  firewall; the records catch up on the first pass after Redis is back.
