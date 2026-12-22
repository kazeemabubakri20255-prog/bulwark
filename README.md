# Bulwark

Brute force detection and automated response for SSH, web logins and APIs.

Bulwark reads authentication logs as they are written, runs detection rules
over them, scores each hit from 0 to 100 and decides whether to block the
source IP, ask a human, or just log it. Every point in the score comes with a
reason, so you can see why something was blocked. It all runs in a Docker lab.

![architecture](docs/img/architecture.png)

**Status:** phases 1–3 of 6 are done (pipeline, detection, scoring). Phase 4
adds the responder that turns a "block" verdict into an nftables ban. The
[design doc](docs/DESIGN.md) has the full plan.

## Quick start

Needs Docker Engine 28+ (Docker Desktop 4.39+) and make.

```bash
git clone https://github.com/kazeemabubakri20255-prog/bulwark.git
cd bulwark
make lab            # build and start everything
make smoke          # phase 1 check: events from every surface
make detect-smoke   # phase 2/3 check: attack the lab, check detections and verdicts
```

To watch it live, run one of these in another terminal and attack from `make attacker`:

```bash
make tail           # auth events
make detections     # rule hits
make decisions      # verdicts with reasons
```

```bash
# inside make attacker
hydra -L /wordlists/users.txt -P /wordlists/passwords.txt -t 4 ssh://172.31.0.10
```

`make help` lists everything, `make reset` wipes the lab.

## How it works

```
outside 172.30.0.0/24          inside 172.31.0.0/24
attacker ──► edge (nftables) ──► target-ssh :22
benign ───┘ (office 172.33.0.0/24)
                             └─► target-web :80 ──► webapp :8000

core 172.32.0.0/24 (internal)
shipper ──► collector (Vector) ──► ingest ──► redis  stream: bulwark:auth
engine  bulwark:auth       ──► R1–R7       ──► bulwark:detections
scorer  bulwark:detections ──► enrich+score ──► bulwark:decisions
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

## Results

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
make test   # unit tests: ingest, engine, scorer, web target, collector parsers
```

Includes the S1–S8 scenarios run offline and the two worked examples from the
design doc. Runner tests need a Redis: `BULWARK_TEST_REDIS=redis://localhost:6379/15`.
CI runs the unit tests and both lab checks on every push.

## Layout

```
lab/         edge firewall, targets, attacker box, lab intel
shipper/     rsyslog config
collector/   Vector config + parser tests
ingest/      AuthEvent validation -> Redis
engine/      detection engine + rules
scorer/      enrichment + scoring
scripts/     lab checks (smoke, detect_smoke)
docs/        design doc, ADRs
```

## Roadmap

1. Lab and log pipeline (done)
2. Detection rules (done)
3. Enrichment and scoring (done)
4. Go responder: expiring nftables bans, account lock, safety rails, Telegram alerts
5. Case store and dashboard
6. Attack simulator and evaluation report, v1.0.0

## Contributing

Read the [design doc](docs/DESIGN.md) and open an issue first. PRs need
`make test`, `make smoke` and `make detect-smoke` passing.

## Safety

The lab is deliberately weak (root SSH login, simple passwords). Run it on
your own machine only and don't expose its ports. Only attack systems you own
or are authorised to test.

## License

MIT
