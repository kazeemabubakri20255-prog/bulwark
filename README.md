# Bulwark

**Automated brute force detection, triage and response for SSH, web logins and APIs.**

Bulwark watches authentication logs in real time, scores every brute force
pattern with an explainable 0–100 risk score, and bans the attacker's IP at the
firewall within seconds when the score says true positive. No human is needed
for clear cases; ambiguous ones go to a human on Telegram. Everything runs in a
local Docker lab started with one command.

![Bulwark pipeline](docs/img/architecture.png)

> **Status: Phase 3 of 6 complete.** Attacks are detected, enriched and given
> an explained verdict (block, escalate, log) within about 2 seconds. Phase 4
> turns "block" into a real firewall ban. See the [design doc](docs/DESIGN.md).

## Triage scoring (Phase 3)

Every detection gets a 0–100 score: the rule's base score plus points for
evidence, each written down as a reason. 80+ means block, 50–79 means a human
decides, below 50 is logged. Weights live in
[`scorer/config/scoring.yaml`](scorer/config/scoring.yaml).

Real output from `make detect-smoke`, the first decision against the Hydra box:

```
BLOCK src_ip=172.30.0.3 score 85: R1 fast-bruteforce
   +40  R1 fast-bruteforce fired: 10 matching attempts in 60s
   +25  reputation: abuse confidence 85%
   +10  source is a hosting/VPS network (LabHost VPS (simulated)), not a home ISP
   +10  targets common attack usernames: admin, root
```

| Scenario (last run) | Verdict | Actions | Time to block |
| --- | --- | --- | --- |
| S1 Hydra brute force on SSH | block | block IP | 0.5 s |
| S4 credential stuffing on the API | block | block IP | 1.3 s |
| S5 brute force, then the right password | block | block IP, lock alice's account | 2.3 s |
| S3 5 IPs attacking one account | escalate | alert a human (no single IP to block) | – |
| S6, S7 normal users and a shared office NAT | none | – | – |

Where the facts come from: an allowlist, a local intel file, and AbuseIPDB if
you set `ABUSEIPDB_API_KEY` (optional, free tier). Lab IPs are private, so the
lab uses a clearly **simulated** intel file
([why](docs/adr/0004-enrichment-sources-and-lab-intel.md)). The design doc's
two worked examples are unit tests and score exactly as documented (95 and 10).

## Detection (Phase 2)

Seven rules, each a short YAML file in [`engine/rules/`](engine/rules/), mapped
to MITRE ATT&CK:

| Rule | Catches | ATT&CK |
| --- | --- | --- |
| R1 fast brute force | 10+ failures from one IP in 60 s | T1110.001 |
| R2 slow brute force | 30+ failures from one IP in 1 h | T1110.001 |
| R3 password spray | one IP failing on 5+ usernames in 10 min | T1110.003 |
| R4 distributed attack | one account failing from 5+ IPs in 10 min | T1110.001 |
| R5 credential stuffing | 10+ real accounts, ≤2 tries each, from one IP | T1110.004 |
| R6 login after attack | a success right after a burst of failures | T1078 |
| R7 username enumeration | 5+ non-existent usernames from one IP | T1589 |

`make detect-smoke` attacks the lab from 8 attacker containers with distinct IPs
while 2 more act as normal users, then checks what fired:

| Scenario (last run) | Rules fired | Time to detect |
| --- | --- | --- |
| S1 Hydra brute force on SSH | R1, R2, R3, R7 | 0.6 s |
| S3 5 IPs attacking one account, 3 tries each | R4 | 0.5 s |
| S4 credential stuffing on the API | R1, R3, R5, R7 | 1.3 s |
| S5 brute force, then the right password | R1, R6 | 1.9 s |
| S6 user mistypes 5 times, then logs in | none | – |
| S7 20 staff behind one NAT IP, 5 typos | none | – |

The same scenarios, plus slow spraying (S2) and a forgotten retry script (S8),
run offline as unit tests in under a second. Every threshold has a test on
both sides of it, and the tests were checked by breaking each rule on purpose:
every deliberate mistake made them fail.

## The pipeline (Phase 1)

- **A realistic, attackable lab:** an nftables edge firewall in front of a real
  OpenSSH server and an Nginx + FastAPI app with an HTML login and a JSON token
  API. No NAT, so targets see each attacker's real IP. The edge already holds
  the expiring blocklist sets the responder will fill in Phase 4.
- **A real-time log pipeline:** an rsyslog shipper (inotify) → Vector parsers →
  an ingest service that validates each event against one schema → the Redis
  stream `bulwark:auth`.
- **Measured, not assumed:** `make smoke` attacks every surface with Hydra and
  curl, then checks that each one produced the right outcomes, from the right
  IP, with p95 latency under 2 s. It also stops the collector mid-attack and
  checks that nothing is lost.

| Check (`make smoke`, last run) | Result |
| --- | --- |
| Surfaces emitting valid AuthEvents | SSH, web, API |
| Log line → stored event latency | median 0.32 s, max 0.51 s |
| Events sent while the collector was down | 3 of 3 delivered after restart |
| Events failing schema validation | 0 |

## Quick start

Requires Docker Engine 28+ (Docker Desktop 4.39+) and `make`.

```bash
git clone https://github.com/kazeemabubakri20255-prog/bulwark.git
cd bulwark
make lab      # build and start everything
make smoke    # run the Phase 1 gate
make detect-smoke # run the Phase 2 gate: real attacks vs detections
make tail     # watch events arrive live (in a second terminal)
make detections # watch rules fire live
make decisions  # watch verdicts, with every reason
make attacker # shell on the attacker box: try hydra yourself
```

Try an attack from the attacker shell and watch it in `make tail`:

```bash
hydra -L /wordlists/users.txt -P /wordlists/passwords.txt -t 4 ssh://172.31.0.10
curl -d 'username=admin&password=admin' http://172.31.0.20/login
```

`make help` lists every command. `make reset` deletes all lab data.

## How it fits together

```
outside 172.30.0.0/24          inside 172.31.0.0/24
attacker ──► edge (nftables) ──► target-ssh :22
benign ───┘ (office 172.33.0.0/24)
                             └─► target-web :80 ──► webapp :8000

core 172.32.0.0/24 (internal)
shipper ──► collector (Vector) ──► ingest ──► redis  stream: bulwark:auth
engine (R1–R7) reads bulwark:auth ──► stream: bulwark:detections
scorer reads bulwark:detections ──► stream: bulwark:decisions
```

Every attempt becomes one **AuthEvent** ([schema](schemas/auth_event.schema.json)):

```json
{"event_id":"01MAFPRKDM211RK8F1TBYEH8WP","ts":"2026-12-22T20:23:23.487Z","surface":"api",
 "src_ip":"172.30.0.3","src_port":42000,"username":"ghost","user_exists":false,
 "outcome":"invalid_user","method":"password","user_agent":"curl/7.88.1",
 "target_host":"target-web","path":"/api/v1/auth/token"}
```

Passwords are never logged, and the ingest gate rejects unknown fields so a bug
cannot leak one downstream.

## Repository layout

| Path | What it is |
| --- | --- |
| `lab/` | Edge firewall, SSH and web targets, attacker box |
| `shipper/` | rsyslog agent: tails auth logs, pushes lines to the collector |
| `collector/` | Vector config and parser unit tests |
| `ingest/` | Schema gate: validates, stamps and stores AuthEvents |
| `engine/` | Detection engine and the R1–R7 rule files |
| `scorer/` | Enrichment and explainable triage scoring |
| `schemas/` | The AuthEvent JSON Schema |
| `scripts/` | `smoke.sh` (Phase 1) and `detect_smoke.sh` (Phases 2–3) gates |
| `docs/` | [Design doc](docs/DESIGN.md) and [decision records](docs/adr/) |

## Tests

```bash
make test         # 128 unit tests: ingest, engine, scorer, web target, collector
make smoke        # Phase 1 gate against the running lab
make detect-smoke # Phase 2+3 gates against the running lab
```

CI runs all of them on every push, including both lab gates.

## Roadmap

![Build plan](docs/img/phases.png)

1. **Lab and log pipeline** ✅
2. **Detection rules R1–R7** ✅
3. **Enrichment and explainable triage scoring** ✅
4. Go responder: expiring nftables bans, account lock, safety rails, Telegram alerts
5. Case store and dashboard
6. Attack simulator, evaluation report, v1.0.0

## Contributing

Contributors are welcome. Start with the [design doc](docs/DESIGN.md), then
open an issue to discuss what you want to build. Each phase lands as its own
pull request, and every PR must keep `make test` and `make smoke` green.

## Safety

The lab is deliberately weak (root SSH login, simple passwords). Run it only on
your own machine and never expose its ports to the internet. Use the attack
tools only against systems you own or are authorised to test.

## License

[MIT](LICENSE) © Kazeem Abubakri
