# Bulwark

Brute force detection and automated response for SSH, web logins and APIs.

Bulwark reads authentication logs as they are written, runs detection rules
over them, scores each hit from 0 to 100 and decides whether to block the
source IP, ask a human, or just log it. Every point in the score comes with a
reason, so you can see why something was blocked. It all runs in a Docker lab.

![architecture](docs/img/architecture.png)

**Status:** phases 1–5 of 6 are done: pipeline, detection, scoring, the
responder that bans IPs at the firewall, and a dashboard with a live attack
map. Next is the attack simulator and evaluation report. The
[design doc](docs/DESIGN.md) has the full plan.

![dashboard](docs/img/dashboard.png)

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
                             └─► target-web :80 ──► webapp :8000

core 172.32.0.0/24 (internal)
shipper ──► collector (Vector) ──► ingest ──► redis  stream: bulwark:auth
engine  bulwark:auth       ──► R1–R7       ──► bulwark:detections
scorer  bulwark:detections ──► enrich+score ──► bulwark:decisions (signed)
responder (inside edge)    ──► nftables bans, account locks, alerts ──► bulwark:actions
casestore  all of the above ──► Postgres (cases, decisions, actions, audit log)
api ◄── dashboard (127.0.0.1:3000)  buttons ──► bulwark:commands (signed) ──► responder
```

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

**Response.** A Go binary on the firewall host (in the lab: inside the edge
container's network namespace). It only acts on decisions signed by the
scorer, never bans allowlisted, reserved or (outside the lab) private IPs,
and pauses itself if more than 30 bans happen in a minute. Bans are nftables
set entries with a timeout: 1 h, then 24 h, then 7 days for repeat offenders,
and they expire even if Bulwark is down. Modes: enforce, dry-run, paused.
Every action goes to an audit stream. See
[ADR 0005](docs/adr/0005-responder-on-the-firewall-host.md).

**Dashboard.** A Next.js app over a FastAPI + Postgres case store. Live
attack map, cases with the reason behind every point of the score, bans and
controls (unblock, unlock, mode), and metrics. Buttons don't touch the
firewall directly: they send signed commands that the responder checks and
runs like its own `ctl` commands. The dashboard listens on localhost only.
See [ADR 0006](docs/adr/0006-case-store-and-dashboard-controls.md).

## Results

From `make respond-smoke`, with real traffic:

- Hydra box banned 0.6 s after its first attempt, for 1 h; SSH and web both cut off for it
- other IPs and the office users unaffected
- account attacked from 3 IPs then logged into from a 4th: locked until `ctl unlock`
- manual unblock restores access; a paused responder bans nothing

From `make detect-smoke`: 8 attacker containers and 2 normal-user containers.

| Scenario | Rules | Verdict | Time to block |
| --- | --- | --- | --- |
| S1 Hydra on SSH | R1 R2 R3 R7 | block | 0.5 s |
| S3 5 IPs on one account | R4 | escalate | – |
| S4 credential stuffing on the API | R1 R3 R5 R7 | block | 1.3 s |
| S5 brute force, then the right password | R1 R6 | block + lock account | 2.3 s |
| S6 user mistypes 5 times | – | – | – |
| S7 20 users behind one NAT IP | – | – | – |

## Tests

```bash
make test   # unit tests: ingest, engine, scorer, case store, responder (Go), web target, collector, dashboard types
```

Includes the S1–S8 scenarios run offline and the two worked examples from the
design doc. Runner tests need a Redis (`BULWARK_TEST_REDIS=redis://localhost:6379/15`),
case store tests a Postgres (`BULWARK_TEST_DATABASE=postgresql://...`).
CI runs the unit tests and all four lab checks on every push.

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
docs/        design doc, ADRs
```

## Roadmap

1. Lab and log pipeline (done)
2. Detection rules (done)
3. Enrichment and scoring (done)
4. Responder (done)
5. Case store and dashboard (done)
6. Attack simulator and evaluation report, v1.0.0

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
