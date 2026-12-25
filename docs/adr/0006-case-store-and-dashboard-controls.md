# ADR 0006: Case store copies the streams; dashboard controls go through the responder

- Status: accepted
- Date: 2026-12-25
- Phase: 5

## Context

Phase 5 adds history and a dashboard. The Redis streams are the pipeline's
working memory: capped, and awkward to query ("all cases for this IP", "median
time to ban"). The dashboard also needs buttons for unblock, unlock and mode,
which until now were `ctl` commands run inside the responder container.

## Decisions

**A separate sync process fills Postgres.** `casestore` reads
`bulwark:detections`, `bulwark:decisions`, `bulwark:actions` and
`bulwark:feedback` in that order and writes cases, detections, decisions,
enrichments, actions and an audit log. The last stream ID it applied is
saved in the same transaction as the rows, so a crash or restart neither
loses nor doubles anything, and every insert is idempotent anyway. Nothing in
the pipeline waits on Postgres: if it is down, detection and bans carry on.

**One case per attacker key.** Detections for the same IP (or username, for
R4/R6) join the open case while it has been active in the last hour; after
an hour of quiet the case closes. The case keeps its strongest verdict and
score, but the case page shows the reasons from the decision that actually
caused the ban. The first version showed the highest-scoring decision
instead (R3 at 100), which was not what triggered the ban (R1 at 85).
`make dash-smoke` now checks this.

**Controls are signed commands, not a privileged API.** The API never touches
the firewall. A button sends `POST /api/control/...` with a bearer token; the
API writes `{cmd, arg, actor, at}` to `bulwark:commands` with an HMAC
(`COMMAND_KEY`, separate from the scorer's `SIGNING_KEY`). The responder
reads that stream next to decisions, refuses unsigned or older-than-2-minute
commands, and runs them through the same code as `ctl`, so the allowlist and
the audit trail apply the same way. An unblock also records the ban as a
false positive.

**The dashboard holds the token, the browser doesn't.** Next.js route
handlers proxy reads and controls to the API and add the token server side.
Control requests must carry an `x-bulwark-ui` header and a same-host
`Origin`, so another site open in the browser can't fire them. The dashboard
port is published on 127.0.0.1 only.

**Polling instead of WebSocket.** The live page polls every 2 s (and stops
while the tab is hidden). That's well inside the 15 s time-to-ban target,
needs no extra proxying, and the API stays plain request/response.

## Consequences

- Restarting or rebuilding the case store replays from its saved offsets;
  `make reset` wipes it with the rest of the lab.
- The dashboard has no login of its own. It's fine on localhost; anything
  wider needs one (or a reverse proxy with auth) first.
- Lab locations are simulated (every attacker is "NL"). The map shows one arc
  per country and verdict, so the Phase 6 simulator should give its
  distributed attacks a few more simulated countries.
