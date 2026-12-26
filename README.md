# Bulwark

Brute force detection and automated response for SSH, web logins and APIs.

Bulwark reads authentication logs as they are written, runs detection rules
over them, scores each hit from 0 to 100 and decides whether to block the
source IP, ask a human, or just log it. Every point in the score comes with a
reason, so you can see why something was blocked. It all runs in a Docker lab.

![architecture](docs/img/architecture.png)

**Live demo: [bulwark-eosin.vercel.app](https://bulwark-eosin.vercel.app)**, a replay of a
real attack session recorded in the lab (see [Demo mode](#demo-mode)).

**Status:** v1.0. All six phases are done and `make eval` meets every v1
target (results below). The [design doc](docs/DESIGN.md) has the full design.

![Bulwark dashboard: each row is an attacker, each tick a login attempt, and the bar is the moment it was banned at the firewall. Then a case file with every point of the score.](docs/img/demo.gif)

## Quick start

Needs Docker Engine 28+ (Docker Desktop 4.39+) and make.

```bash
git clone https://github.com/kazeemabubakri20255-prog/bulwark.git
cd bulwark
make lab            # build and start everything
make smoke          # phase 1 check: events from every surface
make detect-smoke   # phase 2/3 check: attack the lab, check detections and verdicts
make respond-smoke  # phase 4 check: real bans, account lock, unblock, kill switch
make dash-smoke     # phase 5 check: blocks trace to their reasons, dashboard controls work
make eval           # phase 6: all eight scenarios on a fresh lab, checked against the v1 targets
```

Then open the dashboard at http://localhost:3000.

To watch it live, run one of these in another terminal and attack from `make attacker`:

```bash
make tail           # auth events
make detections     # rule hits
make decisions      # verdicts with reasons
make responder      # mode, active bans, recent actions
```

```bash
# inside make attacker
hydra -L /wordlists/users.txt -P /wordlists/passwords.txt -t 4 ssh://172.31.0.10
```

`make help` lists everything, `make reset` wipes the lab. Undo a ban with
`make unblock IP=...`, stop all automatic actions with `make mode M=paused`.

Alerts: copy `.env.example` to `.env` and set `NTFY_URL` (free ntfy app, no
account), `DISCORD_WEBHOOK_URL` or the Telegram pair. Keep `.env` out of git.

## How it works

```
outside 172.30.0.0/24          inside 172.31.0.0/24
attacker ──► edge (nftables) ──► target-ssh :22
benign ───┘ (office 172.33.0.0/24)
                             ├─► target-web :80 ──► webapp :8000
                             └─► portal-web :80 ──► portal-app :8000

core 172.32.0.0/24 (internal)
shipper ──► collector (Vector) ──► ingest ──► redis  stream: bulwark:auth
engine  bulwark:auth       ──► R1–R7       ──► bulwark:detections
scorer  bulwark:detections ──► enrich+score ──► bulwark:decisions (signed)
responder (inside edge)    ──► nftables bans, account locks, alerts ──► bulwark:actions
casestore  all of the above ──► Postgres (cases, decisions, actions, audit log)
api ◄── dashboard (127.0.0.1:3000)  buttons ──► bulwark:commands (signed) ──► responder
```

`portal-web` is a second web target, a stand-in product login, so you can watch
the same pipeline defend more than one site at once. Any inside service that
writes AuthEvents is covered; a ban at the edge keeps the attacker off all of them.

**Pipeline.** rsyslog tails the sshd and web auth logs and pushes each line to
Vector, which parses it into an [AuthEvent](schemas/auth_event.schema.json).
The ingest service validates it and appends it to a Redis stream. Log line to
stored event takes about 0.3 s. Passwords are never logged.

**Detection.** Seven rules in [`engine/rules/`](engine/rules/):

| Rule | Fires on | ATT&CK |
| --- | --- | --- |
| R1 fast brute force | 10+ failures from one IP in 60 s | T1110.001 |
| R2 slow brute force | 30+ failures from one IP in 1 h | T1110.001 |
| R3 password spray | one IP failing on 5+ usernames in 10 min | T1110.003 |
| R4 distributed attack | one account failing from 5+ IPs in 10 min | T1110.001 |
| R5 credential stuffing | 10+ real accounts, ≤2 tries each, one IP | T1110.004 |
| R6 login after attack | a success after 8+ failures | T1078 |
| R7 username enumeration | 5+ unknown usernames from one IP | T1589 |

**Scoring.** Base score from the rule, plus or minus points for evidence:
reputation, hosting network, Tor, scripted timing, common target usernames,
other rules on the same IP, a previous clean login, shared NAT. 80+ blocks,
50–79 goes to a human, the rest is logged. Weights are in
[`scorer/config/scoring.yaml`](scorer/config/scoring.yaml). The first decision
against the Hydra box in the lab:

```
BLOCK src_ip=172.30.0.3 score 85: R1 fast-bruteforce
   +40  R1 fast-bruteforce fired: 10 matching attempts in 60s
   +25  reputation: abuse confidence 85%
   +10  source is a hosting/VPS network (LabHost VPS (simulated)), not a home ISP
   +10  targets common attack usernames: admin, root
```

Reputation comes from a local intel file, plus AbuseIPDB if you set
`ABUSEIPDB_API_KEY`. Lab IPs are private, so the lab uses a simulated intel
file ([ADR 0004](docs/adr/0004-enrichment-sources-and-lab-intel.md)).

**What about someone who just forgot their password?** They look almost
nothing like an attacker, and no single signal bans anyone. The fast rule
needs 10 failures in 60s; a person fumbling their password a few times never
gets there. If they somehow do, the score is built from signals they don't
set off: they are on a home or mobile connection rather than a hosting
network, their IP has no abuse history, and they are typing their own real
username, not `admin` or names that don't exist. That lands them well under
the block threshold, so it is logged or sent to a human, not banned. On top
of that, an IP that logged in cleanly in the last week is held back from an
automatic ban, and a real user almost always has that recent clean login. An
attacker trips many signals at once; a forgetful user trips one, weakly, with
a history that vouches for them.

**Response.** A Go binary on the firewall host (in the lab: inside the edge
container's network namespace). It only acts on decisions signed by the
scorer, never bans allowlisted, reserved or (outside the lab) private IPs,
and pauses itself if more than 30 bans happen in a minute. Bans are nftables
set entries with a timeout: 1 h, then 24 h, then 7 days for repeat offenders,
and they expire even if Bulwark is down. Modes: enforce, dry-run, paused.
Every action goes to an audit stream. See
[ADR 0005](docs/adr/0005-responder-on-the-firewall-host.md).

**Pre-blocking known-bad IPs (optional, off by default).** By default an IP is
only banned once it attacks; reputation just raises the score. If you want the
other trade-off, the `preblock` component reads a threat feed (a file, or the
AbuseIPDB blacklist with `ABUSEIPDB_API_KEY`) and bans listed IPs before they
reach the login. It bans nothing itself: it emits the same signed block decision
the scorer does, so the allowlist, circuit breaker, mode and audit trail all
still apply. Turn it on with `PREBLOCK_ENABLED=1`. It is floored high
(`PREBLOCK_MIN_CONFIDENCE`, default 95), hosting-only by default, and capped per
run, because banning on reputation alone will catch shared addresses that have
done nothing to you. See [ADR 0010](docs/adr/0010-preblock-known-bad-ips.md).

**Dashboard.** A Next.js app over a FastAPI + Postgres case store, designed
as an evidence file rather than a generic dark SOC screen: oxblood and cream
paper, with colour used like pens on a document (green for normal logins,
blue for review, red for bans). Type is Redaction, a serif made for legal
documents, with Schibsted Grotesk and Courier Prime. The live view is a
tape: one row per source, one tick per login attempt, and a solid bar over
the row from the moment it was banned at the firewall. Every case opens as a
file: a real-time timeline, the score as a ledger with the reason for each
point, the source, the evidence and the chain of custody. Bans and controls
(release, unlock, mode switch) and metrics complete it. Buttons don't touch the
firewall directly: they send signed commands that the responder checks and
runs like its own `ctl` commands. The dashboard listens on localhost only.
See [ADR 0006](docs/adr/0006-case-store-and-dashboard-controls.md).

**Old evidence never bans.** After downtime, a backlog of old events still
fills the rule windows but raises no detection, and the responder refuses to
act on any decision whose evidence is over 10 minutes old. See
[ADR 0008](docs/adr/0008-old-evidence-never-bans.md).

**The firewall and the records stay in step.** If saving a ban fails after it
went into the firewall, the responder retries, then alerts. Every 2 minutes it
compares the firewall's blocklist with its records and repairs either side:
a ban with no record gets one, a ban the firewall lost is put back for the
time it has left, and nothing on the allowlist is ever restored. See
[ADR 0009](docs/adr/0009-firewall-and-records-reconcile.md).

## Demo mode

The dashboard can run on its own as a public demo. With `BULWARK_DEMO=1`, or
automatically on Vercel, it replays a real four-minute session recorded in the
lab (`dashboard/demo/session.json`: Hydra, credential stuffing, a password
spray, a breached account getting locked, a distributed attack and two normal
users). Times are shifted to now and the session loops, so the tape fills and
bans land live. The buttons explain that they are off.

To deploy it on Vercel: import this repository, set the root directory to
`dashboard`, and deploy. Nothing else is needed.

## Results

From `make respond-smoke`, with real traffic:

- Hydra box banned about 5 s after its first attempt, for 1 h; SSH and web both cut off for it
- other IPs and the office users unaffected
- account attacked from 3 IPs then logged into from a 4th: locked until `ctl unlock`
- manual unblock restores access; a paused responder bans nothing

From `make eval`, which runs all eight scenarios from the design doc on a fresh
lab ([simulator/](simulator/), full output in [results/](results/)):

<!-- eval:start -->
Run 2026-12-25 19:36 UTC on a fresh lab, responder in enforce mode, real traffic.

| Metric | v1 target | Measured | |
| --- | --- | --- | --- |
| Time to detect | under 10 s from the qualifying event, every attack | max 0.5 s | pass |
| Time to block | under 15 s from the first attempt (S1, S4, S5) | max 5.9 s, median 0.6 s | pass |
| Attempts before block | under 15 for S1 | 12 | pass |
| Detection rate | 5 of 5 attacks (S1–S5) | 5 of 5 | pass |
| Benign auto-blocks | 0 during S6–S8 | 0 | pass |

| Scenario | Expected | Rules | Verdict | Score | Detect | Block | Attempts | |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| S1 Hydra fast brute force | block | R1 | block | 85 | 0.49 s | 5.91 s | 12 | pass |
| S2 Slow password spray | block or escalate | R3 R4 | block | 80 | 0.51 s | 20.66 s | 5 | pass |
| S3 Distributed attack, 10 IPs on one account | escalate | R4 | escalate | 70 | 0.3 s | – | – | pass |
| S4 Credential stuffing | block | R1 R3 R5 | block | 100 | 0.37 s | 0.55 s | 18 | pass |
| S5 Brute force that ends in the right password | block, lock account | R1 R6 | block + lock | 100 | 0.1 s | 0.54 s | 13 | pass |
| S6 User mistypes 5 times, then logs in | ignore | – | none | – | – | – | – | pass |
| S7 20 users behind one NAT IP, some typos | ignore | – | none | – | – | – | – | pass |
| S8 Client retrying an old password | log or escalate, never block | R2 | log | 30 | 0.52 s | – | – | pass |

Detect: from the event that crossed the rule's threshold to the detection. Block: from the attacker's first attempt to the nftables ban. Attempts: logins the attacker got in before the ban.
<!-- eval:end -->

## Tests

```bash
make test   # unit tests: ingest, engine, scorer, preblock, case store, responder (Go), web target, collector, dashboard types
```

Includes the S1–S8 scenarios run offline and the two worked examples from the
design doc. Runner tests need a Redis (`BULWARK_TEST_REDIS=redis://localhost:6379/15`),
case store tests a Postgres (`BULWARK_TEST_DATABASE=postgresql://...`).
CI runs the unit tests, all four lab checks and a quick `make eval` on every push.

## Layout

```
lab/         edge firewall, targets, attacker box, lab intel
shipper/     rsyslog config
collector/   Vector config + parser tests
ingest/      AuthEvent validation -> Redis
engine/      detection engine + rules
scorer/      enrichment + scoring
responder/   Go responder: bans, locks, alerts, signed commands
api/         case store sync + API (FastAPI, Postgres)
dashboard/   Next.js dashboard
scripts/     lab checks (smoke, detect_smoke, respond_smoke, dash_smoke)
simulator/   S1-S8 scenarios and make eval
results/     latest evaluation (eval.md, eval.json)
docs/        design doc, ADRs
```

## Roadmap

1. Lab and log pipeline (done)
2. Detection rules (done)
3. Enrichment and scoring (done)
4. Responder (done)
5. Case store and dashboard (done)
6. Attack simulator and evaluation report, v1.0.0 (done)

## Contributing

Read the [design doc](docs/DESIGN.md) and open an issue first. PRs need
`make lint`, `make test` and the four lab checks passing.

## Safety

The lab is deliberately weak (root SSH login, simple passwords). Run it on
your own machine only and don't expose its ports. The dashboard can unban
IPs and switch the responder off, so keep it on localhost. Only attack systems you own
or are authorised to test.

## License

MIT
