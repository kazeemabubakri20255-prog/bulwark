# Bulwark

**Automated brute force detection, triage and response for SSH, web logins and APIs.**

Bulwark watches authentication logs in real time, scores every brute force
pattern with an explainable 0–100 risk score, and bans the attacker's IP at the
firewall within seconds when the score says true positive. No human is needed
for clear cases; ambiguous ones go to a human on Telegram. Everything runs in a
local Docker lab started with one command.

![Bulwark pipeline](docs/img/architecture.png)

> **Status: Phase 1 of 6 complete.** The lab and the real-time log pipeline
> work end to end. Detection, scoring and automatic blocking arrive in phases
> 2–4. See the [design doc](docs/DESIGN.md) for the full plan.

## What works today (Phase 1)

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
make tail     # watch events arrive live (in a second terminal)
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
                             └─► target-web :80 ──► webapp :8000

core 172.32.0.0/24 (internal)
shipper ──► collector (Vector) ──► ingest ──► redis  stream: bulwark:auth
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
| `schemas/` | The AuthEvent JSON Schema |
| `scripts/` | `smoke.sh` end-to-end gate |
| `docs/` | [Design doc](docs/DESIGN.md) and [decision records](docs/adr/) |

## Tests

```bash
make test     # ingest + web target unit tests, collector parser tests
make smoke    # full end-to-end gate against the running lab
```

CI runs all of them on every push, including the full lab smoke test.

## Roadmap

![Build plan](docs/img/phases.png)

1. **Lab and log pipeline** ✅
2. Detection rules R1–R7 (brute force, spraying, distributed, stuffing, login after attack)
3. Enrichment (AbuseIPDB, GeoLite2, Tor) and explainable triage scoring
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
