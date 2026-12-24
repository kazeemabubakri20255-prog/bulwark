# ADR 0005: Responder runs on the firewall host and only acts on signed decisions

- Status: accepted
- Date: 2026-12-24
- Phase: 4

## Context

The responder is the only part of Bulwark that changes anything: it bans IPs
and locks accounts. A bug or an abused input here locks real users out, so
it has to be small, hard to trick and easy to undo.

## Decisions

**Where it runs.** In the lab the responder shares the edge container's
network namespace (`network_mode: service:edge`) and has `NET_ADMIN`. That
is the Docker equivalent of a binary installed on the firewall host. It
edits only the `inet bulwark` table, and the edge's ruleset now replaces
only that table: the first version ran `flush ruleset`, which also deleted
Docker's DNS rules in that namespace and broke name resolution.

**Signed decisions.** The scorer adds an HMAC-SHA256 signature
(`SIGNING_KEY`) to every decision. The responder refuses unsigned, wrongly
signed or edited decisions, so anything else that can write to Redis
cannot make it ban an IP.

**Before any ban:** valid IP, not on the allowlist (the lab allowlists the
target and core networks), not loopback/link-local/multicast, not private
unless `LAB_MODE=1`, and under 30 bans in the last minute. The 31st trips the
circuit breaker: the responder switches itself to `paused` and sends an
alert. A flood of bans more likely means a broken rule than a flood of
attackers.

**Bans expire by themselves.** nftables set timeouts, so a ban ends even if
Bulwark is down. Ladder: 1 h, 24 h, then 7 days for bans within a week.

**One ban per attack.** R1, R3 and R7 often fire on the same burst within
milliseconds. The first version banned on each, which took a first-time
attacker straight to 7 days and sent three alerts. An IP that is already
banned is now skipped, and so is its duplicate alert.

**Modes:** `enforce`, `dry-run` (log what would happen) and `paused` (the
kill switch). They are stored in Redis, so they survive restarts and can be
switched with `make mode M=...`. The lab checks that attack on purpose
(`make smoke`, `make detect-smoke`) switch to dry-run while they run.

**Alerts** go to every configured channel (ntfy, Discord, Telegram). One
failing doesn't stop the others. Repeats for the same IP and verdict are
throttled for 10 minutes unless the decision banned or locked something.

**Everything is audited** in `bulwark:actions` (what, why, result, who). A
manual unblock is also written to `bulwark:feedback` as a false positive,
for tuning later.

## Consequences

- `make respond-smoke` shows a 0.6 s time from first attempt to ban, traffic
  from the banned IP cut on both SSH and web, other IPs unaffected, account
  lock and unlock, unblock, and the kill switch.
- The lab's account lock covers the web app (admin endpoint). Locking SSH
  accounts would need an agent on the SSH host; not done in v1.
- IPv6 bans are per address, not per /64 as the design doc first said. The
  lab has no IPv6; revisit when there is a real IPv6 deployment.
