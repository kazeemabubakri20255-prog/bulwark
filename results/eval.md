# Bulwark evaluation

Run 2026-12-25 10:08 UTC on a fresh lab, responder in enforce mode, real traffic.

| Metric | v1 target | Measured | |
| --- | --- | --- | --- |
| Time to detect | under 10 s from the qualifying event, every attack | max 0.5 s | pass |
| Time to block | under 15 s from the first attempt (S1, S4, S5) | max 6.8 s, median 0.5 s | pass |
| Attempts before block | under 15 for S1 | 12 | pass |
| Detection rate | 5 of 5 attacks (S1–S5) | 5 of 5 | pass |
| Benign auto-blocks | 0 during S6–S8 | 0 | pass |

| Scenario | Expected | Rules | Verdict | Score | Detect | Block | Attempts | |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| S1 Hydra fast brute force | block | R1 | block | 85 | 0.5 s | 6.77 s | 12 | pass |
| S2 Slow password spray | block or escalate | R3 R4 | block | 80 | 0.51 s | 20.62 s | 5 | pass |
| S3 Distributed attack, 10 IPs on one account | escalate | R4 | escalate | 70 | 0.48 s | – | – | pass |
| S4 Credential stuffing | block | R1 R3 R5 R7 | block | 100 | 0.45 s | 0.52 s | 20 | pass |
| S5 Brute force that ends in the right password | block, lock account | R1 R6 | block + lock | 100 | 0.37 s | 0.53 s | 13 | pass |
| S6 User mistypes 5 times, then logs in | ignore | – | none | – | – | – | – | pass |
| S7 20 users behind one NAT IP, some typos | ignore | – | none | – | – | – | – | pass |
| S8 Client retrying an old password | log or escalate, never block | R2 | log | 30 | 0.51 s | – | – | pass |

Detect: from the event that crossed the rule's threshold to the detection. Block: from the attacker's first attempt to the nftables ban. Attempts: logins the attacker got in before the ban.
