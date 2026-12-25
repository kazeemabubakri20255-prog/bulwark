# Bulwark design doc

Automated brute force detection, triage and response pipeline

Kazeem Abubakri · first written 21 Dec 2026 · live copy kept in sync with this file

## Overview

Bulwark watches SSH, web and API login logs, gives each brute force pattern an explainable 0–100 risk score, and blocks the attacker’s IP within seconds when the score says true positive. No human is needed for clear cases. The whole system runs in a local Docker lab started with one command.

**Goals**

- Detect fast brute force, password spraying, distributed attacks, credential stuffing and post-attack logins across SSH, web login and API auth, in real time (target: under 10 s from the first qualifying event).
- Triage every detection with enrichment and a scored verdict that lists its reasons.
- Auto-block true positives with bans that expire on their own; send ambiguous cases to a human on Telegram.
- Prove it with a reproducible attack simulator and published metrics.

**Non-goals for v1**

- Not a general SIEM: authentication attacks only.
- No machine learning: rules plus weighted scoring, so every decision can be explained. ML is a possible v2.
- No production cloud deployment.

**Prior art and where Bulwark differs**

| Tool | What it does | Gap Bulwark targets |
| --- | --- | --- |
| Fail2ban | Regex on logs, bans after a fixed number of failures | No triage, no cross-IP correlation, no case record |
| CrowdSec | Behaviour scenarios, shared community blocklist, bouncers that block | Less focus on per-decision scoring with reasons and SOAR-style case handling |
| Wazuh active response | SIEM rule fires a script | Heavy stack; triage logic is left to you |
| Shuffle, TheHive + Cortex | General SOAR playbooks | Detection and triage must be built by you |

Bulwark’s angle: purpose-built triage for auth attacks, strict safety rails, and measured results.

## Threat model

Bulwark covers five credential attacks, mapped to MITRE ATT&CK, and must tell them apart from five benign patterns that look similar.

**Attacks in scope**

| Attack | ATT&CK | Main signal | Surfaces |
| --- | --- | --- | --- |
| Fast brute force (password guessing) | T1110.001 | Many failures from one IP against one or a few accounts | SSH, web, API |
| Password spraying | T1110.003 | One IP tries many usernames with few attempts each, often slowly | SSH, web, API |
| Credential stuffing | T1110.004 | Many valid usernames failing from one IP or ASN, about one try per user | Web, API |
| Distributed brute force | T1110.001 | One account attacked from many IPs | SSH, web, API |
| Login after attack | T1078 Valid Accounts | A success that follows a burst of failures for the same IP or user | SSH, web, API |

Username enumeration (many invalid usernames) is tracked as a supporting signal, not an attack on its own.

**Benign look-alikes that must never be auto-blocked**

- A user who mistypes their password a few times, then succeeds.
- Many people behind one shared NAT IP, such as a campus or office Wi-Fi.
- A misconfigured client or script retrying the same old password on a timer.
- Health checks and monitoring probes.
- Admin or CI traffic from known internal ranges, including load tests.

  In the lab, normal users sit on their own office network (172.33.0.0/24), so their IPs never mix with the attacker boxes. A simulated intel file gives the attacker network a bad VPS reputation and the office network a shared-NAT home-ISP profile; see docs/adr/0004 in the repo.

## Architecture

Logs flow down the right side, decisions come back along the bottom, and only the responder reaches back to the edge firewall.

![Bulwark pipeline: an IP is banned at the edge only when its triage score reaches 80](img/architecture.png)

Attackers, benign users · Hydra, scripts, NAT pool\
Edge gateway · nftables firewall\
Targets · SSH, web login, API\
Shipper and collector · rsyslog, Vector, ingest\
Detection engine · Rules R1 to R7, time windows\
Enrichment · AbuseIPDB, GeoIP, ASN, Tor\
Triage scorer · 0 to 100 score with reasons\
Responder · Bans IP, locks account\
Notifier · Telegram alert to a human\
Case store and API · FastAPI, PostgreSQL\
Dashboard · Live feed, cases, metrics\
auth logs\
AuthEvents\
detections\
score 80 or more\
nftables ban with TTL\
50 to 79\
actions

Every decision, including log-only verdicts below 50, is also written to the case store, so the dashboard shows what Bulwark ignored as well as what it blocked.

## Components

Bulwark is eight small services. Only the responder holds network privileges, which keeps the dangerous part small and easy to audit.

| Component | Responsibility | Tech |
| --- | --- | --- |
| Collector | An rsyslog shipper tails sshd and web auth logs with inotify and pushes each line over TCP; Vector parses each line into one common AuthEvent; an ingest service checks it against the schema and appends it to the Redis stream bulwark:auth | rsyslog (imfile), Vector (VRL, unit-tested), FastAPI ingest, Redis Streams |
| Detection engine | Keeps sliding time windows per IP, user and ASN; evaluates rules; emits Detections with a cooldown so the same attack is not reported twice | Python 3.12; in-memory event-time windows, rebuilt from the Redis stream on restart |
| Enrichment | Adds allowlist membership, then facts from a local intel file (CIDR to reputation, ASN, hosting, shared NAT), then AbuseIPDB reputation, hosting and Tor flags when an API key is set (cached 24 h), then a Tor exit list file | Python; intel file (offline), optional AbuseIPDB free tier, optional Tor exit list |
| Triage scorer | Turns a Detection plus enrichment into a 0–100 score, a list of reasons and a verdict | Python; weights in YAML |
| Responder | Adds IPs to an nftables set with a timeout; locks accounts through the target’s admin hook; supports dry-run | Go, single static binary with NET\_ADMIN, running in the edge firewall’s network namespace; acts only on HMAC-signed decisions |
| Notifier | Sends alerts to ntfy, Discord and Telegram (any combination); repeats for the same IP are throttled for 10 minutes. Unblock, mode and unlock work from the command line or the dashboard | Built into the Go responder |
| Case store and API | Stores cases, detections, decisions, actions and the audit log; serves the dashboard | FastAPI, PostgreSQL |
| Dashboard | Live attack map and login feed (refreshed every 2 s), case view with the reasons behind the ban, bans and controls, metrics page | Next.js, localhost only; controls go to the responder as signed commands (ADR 0006) |

Phase 1 changed the collector in two ways. Vector’s file source checks a quiet file only every 10 s, so a push shipper replaced file tailing; ingest latency fell from up to 8 s to about 0.3 s. A schema gate between Vector and Redis rejects malformed events into bulwark:deadletter instead of passing them on. Both decisions are recorded in [docs/adr](adr/).

## Detection rules

Seven rules ship in v1, built and tested in Phase 2. Each one lives in its own YAML file, so thresholds can be tuned without touching code. The defaults below are starting points, to be tuned after the first evaluation run.

| ID | Rule | Default logic | ATT&CK |
| --- | --- | --- | --- |
| R1 | Fast brute force | 10 or more failures from one IP within 60 s | T1110.001 |
| R2 | Slow brute force | 30 or more failures from one IP within 1 h | T1110.001 |
| R3 | Password spray | One IP fails on 5 or more distinct usernames within 10 min, unless over 20% of that IP’s attempts succeed | T1110.003 |
| R4 | Distributed attack | One username fails from 5 or more IPs within 10 min | T1110.001 |
| R5 | Credential stuffing | 10 or more distinct valid usernames fail from one IP within 10 min, at most 2 tries each, unless over 20% succeed (per-ASN grouping comes with enrichment in Phase 3) | T1110.004 |
| R6 | Login after attack | A success within 15 min after 8 or more failures from the same IP, or after 8 or more failures on the same account from at least 3 IPs | T1078 |
| R7 | Username enumeration | 5 or more invalid usernames from one IP within 10 min (supporting signal) | T1589 (closest fit) |

Phase 2 tuned three rules against the benign scenarios. R6 needs 8 failures, not 5, so a user who mistypes 5 times and then logs in fires nothing. R3 and R5 ignore an IP whose attempts mostly succeed, which keeps an office behind one NAT IP quiet. A script retrying an old password (S8) still fires R2, whose base score of 30 keeps it at log only.

Rule file example:

```yaml
id: R1
name: fast-bruteforce
key: src_ip
match: { outcome: [failure, invalid_user] }
window: 60s
threshold: 10
cooldown: 5m
base_score: 40
attack: T1110.001
```

## Triage scoring

Each detection starts from its rule’s base score, then gains or loses points for each piece of evidence. The final score decides the verdict, and every point is stored as a reason, so any block can be explained line by line.

```latex
\text{score} = \min\big(100,\ \max\big(0,\ \text{base}_{\text{rule}} + \textstyle\sum_i w_i\big)\big)
```

**Base scores:** R1 40 · R2 30 · R3 45 · R4 35 · R5 45 · R6 60 · R7 20.

| Evidence | Points |
| --- | --- |
| AbuseIPDB confidence 75 or higher | +25 |
| AbuseIPDB confidence 25–74 | +10 |
| Tor exit node | +15 |
| Hosting or VPS ASN | +10 |
| More than half the usernames tried are invalid | +10 |
| Targets common names (root, admin, test, oracle) | +10 |
| Machine-like timing: 1 or more tries per second with little jitter | +10 |
| Other rules fired for the same IP in the last hour | +10 per rule, at most +20 |
| The same user logged in cleanly from this IP in the last 7 days (a login right after an attack does not count) | −30 |
| IP is a known shared NAT with a normal success ratio | −25 |
| IP is allowlisted | Verdict forced to ignore |

**Verdicts**

- **80 or above:** auto-block (true positive).
- **50–79:** escalate to a human on Telegram; no automatic block.
- **Below 50:** log only.
- R6 (login after attack) always escalates at least, and also locks the account when it scores 80 or above.

**Worked examples**

- Hydra against SSH from a VPS: R1 40 + VPS 10 + timing 10 + root 10 + AbuseIPDB 25 = **95, block**.
- A user mistypes 6 times: R1 does not fire (threshold 10). Even if it did, −30 for a known-good login keeps it at **10, log only**.

## Response policy and safety rails

Every ban expires on its own, and a wrong block costs one tap to undo. An automated blocker that locks out real users is worse than none, so the rails below are as important as detection.

**Response actions**

| Situation | Action |
| --- | --- |
| First auto-block for an IP | nftables ban for 1 h |
| Second block within 7 days | 24 h |
| Third or later block within 7 days | 7 days |
| Distributed attack (R4) | Block only the IPs that each score 80 or above; escalate the account to a human |
| Login after attack (R6) at 80 or above | Block the IP, lock the account, kill its sessions, force a password reset, alert |

Bans target a single IPv4 or IPv6 address. Only the first decision bans: other rules firing on the same attack while the IP is banned are recorded as skipped, so one attack never climbs the ladder by itself. Expiry uses nftables set timeouts, so bans still end if Bulwark crashes.

**Safety rails**

- **Allowlist:** listed CIDRs are never blocked, checked twice, in the scorer and again in the responder.
- **Circuit breaker:** more than 30 new blocks in one minute pauses auto-blocking and sends an alert.
- **Dry-run mode:** per surface, logs what would have been blocked.
- **Kill switch:** `make mode M=paused` stops all automatic actions, and the circuit breaker switches to paused by itself.
- **Input validation:** the responder only takes signed actions from the scorer queue, checks IP format, and refuses private ranges outside lab mode.
- **Audit and feedback:** every action records what, why and who. Each unblock is saved as a false-positive label for tuning.

## Event schema and data model

All three surfaces are normalised into one AuthEvent shape, so every rule works the same way on SSH, web and API traffic.

```json
{
  "event_id": "01JF8Z...",
  "ts": "2026-12-21T15:43:07.120Z",
  "surface": "ssh | web | api",
  "src_ip": "203.0.113.45",
  "src_port": 51422,
  "username": "root",
  "user_exists": true,
  "outcome": "success | failure | invalid_user",
  "method": "password | publickey | token",
  "user_agent": "python-requests/2.32",
  "target_host": "target-ssh",
  "raw": "<original log line>"
}
```

Passwords are never logged, not even hashed.

**PostgreSQL tables**

| Table | Holds |
| --- | --- |
| cases | One incident per attacker key: status, verdict, final score, opened and closed times |
| detections | Each rule firing: rule ID, key, window counts, first and last event times |
| enrichments | Reputation, geo, ASN and Tor results per IP, with fetch time |
| decisions | Score, reasons list (JSON), verdict, scorer version |
| actions | Block, unblock, lock or notify, with target, TTL, result and actor (auto or human) |
| audit\_log | Append-only record of every change, including config and allowlist edits |

## Lab environment and attack simulator

`make lab` starts the whole lab in Docker. All attacker traffic passes through an edge gateway container, and that gateway is where the responder applies its nftables bans. Blocks therefore act on real traffic without touching the host’s firewall.

**Lab containers**

- **edge:** router and firewall in front of the targets; the responder controls its nftables.
- **target-ssh:** OpenSSH with seeded test users and Debian’s default PAM setup, which delays each failed password by about 2 s, as a stock server does.
- **target-web:** Nginx plus a small FastAPI app with an HTML login (`/login`) and a JSON API (`/api/v1/auth/token`), both writing structured auth logs, plus an admin hook for account locks.
- **attackers:** a Hydra/Kali-style image, scaled to many containers with distinct IPs for distributed scenarios.
- **benign users:** scripted normal users, including a NAT pool where 20 users share one IP.

Only fake accounts and generated credential lists are used. Real leaked credentials are never used.

**Scenarios and expected verdicts**

| ID | Scenario | Surface | Expected |
| --- | --- | --- | --- |
| S1 | Hydra fast brute force | SSH | Block |
| S2 | Slow password spray, 1 try per user per minute | Web | Block or escalate |
| S3 | Distributed attack, 10 IPs on one account | SSH | Escalate, block the worst IPs |
| S4 | Credential stuffing with a generated list | API | Block |
| S5 | Brute force that ends in a correct password | Web | Block, lock account, alert |
| S6 | User mistypes 4–6 times, then succeeds | Web | Ignore |
| S7 | 20 users behind one NAT IP, some typos | Web, API | Ignore |
| S8 | Client retrying an old password every 30 s | API | Log or escalate, never block |

## Evaluation and metrics

The v1 bar is to detect every attack scenario within 10 s, block true positives within 15 s, and make zero automatic blocks on the benign scenarios. `make eval` runs S1–S8 from a clean lab, then writes a JSON result file and a Markdown table that goes straight into the README.

| Metric | Definition | v1 target |
| --- | --- | --- |
| Time to detect | First malicious event to first Detection | Under 10 s |
| Time to block | First malicious event to the nftables rule taking effect | Under 15 s |
| Attempts before block | Login attempts the attacker got through before the ban | Under 15 for S1 |
| Detection rate | Attack scenarios S1–S5 detected | 5 of 5 |
| Benign auto-blocks | Automatic blocks during S6–S8 | 0 |

CI runs a short smoke version of the evaluation on every push, so a rule change that breaks detection fails the build. The v1.0 run met all five targets: every attack detected within 0.5 s of its qualifying event, fast attacks blocked in 7 s or less, 12 attempts before the S1 ban, 5 of 5 attacks detected, and 0 automatic blocks on S6 to S8. Full tables are in [results/eval.md](../results/eval.md).

## Tech stack and repo structure

Python for the engine, Go for the privileged responder, FastAPI and Next.js for the API and dashboard, all in one monorepo on GitHub (kazeemabubakri20255-prog/bulwark). Every tool used is free.

```
bulwark/
├── docker-compose.yml
├── Makefile            # make lab, make eval, make test
├── lab/                # edge, target-ssh, target-web, attacker, benign
├── collector/          # vector.toml and VRL parsers
├── engine/             # detection, enrichment, scoring (Python)
│   ├── rules/          # R1–R7 YAML
│   └── weights.yaml
├── responder/          # Go, nftables
├── notifier/           # Telegram bot
├── api/                # FastAPI + PostgreSQL migrations
├── dashboard/          # Next.js
├── simulator/          # S1–S8 scenarios
├── eval/               # metrics runner and report
├── docs/               # architecture, decision records
└── .github/workflows/  # lint, tests, eval smoke
```

## Phases and milestones

Bulwark is built in six phases. Each phase ends with a review, and the next phase starts only after its gate is met.

![Build plan: six phases, each closed by a review gate](img/phases.png)

Phase 1 · Lab and log pipeline · Delivers: Docker lab plus Vector parsing SSH, web and API logs into AuthEvents on Redis Streams · Gate: make lab works from a clean clone; every surface emits valid AuthEvents\
Phase 2 · Detection rules · Delivers: R1 to R7 as YAML, sliding windows, dedupe and cooldown, unit tests · Gate: each rule fires on its scenario and stays quiet on S6 to S8\
Phase 3 · Enrichment and scoring · Delivers: AbuseIPDB, GeoLite2 and Tor lookups with caching; scorer that stores its reasons · Gate: the worked examples score exactly as documented\
Phase 4 · Response and alerts · Delivers: Go responder on nftables, ban ladder, safety rails, Telegram bot · Gate: S1 blocked in under 15 s; kill switch and circuit breaker tested\
Phase 5 · Case store and dashboard · Delivers: FastAPI and PostgreSQL case store; Next.js dashboard built from chosen references · Gate: every block can be traced to its reasons in the dashboard\
Phase 6 · Evaluation and release · Delivers: S1 to S8 simulator, make eval report, README with metrics, demo GIF, CI · Gate: all v1 targets met, v1.0.0 tagged on GitHub

Every phase lands on GitHub as its own pull request, committed under your name only.

## Open questions for review

- [ ] AbuseIPDB: built both ways in Phase 3. An offline intel file is the default; setting ABUSEIPDB\_API\_KEY adds live reputation. Still open: whether you want to get a free key.
- [ ] Responder language: decided 22 Dec 2026. Go for the responder (long-running privileged daemon, single static binary on the firewall host); Python for detection, enrichment, scoring and reporting.
- [ ] SSH account lock: is `usermod -L` plus killing sessions on target-ssh enough for v1?
- [ ] Dashboard design: decided 25 Dec 2026. A live attack map in the style of the Kaspersky and Check Point threat maps: dark navy, blue for normal logins, one red-orange for blocks.
- [ ] Alerts: Phase 4 supports ntfy, Discord and Telegram. Telegram is waiting on an account limit being lifted; ntfy works now with no account.
- [ ] Threshold defaults: accept the R1–R7 values above as starting points to tune after the first eval?
