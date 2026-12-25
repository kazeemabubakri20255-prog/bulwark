# ADR 0007: Evaluation runs on a fresh lab, against a target with Debian's default PAM

- Status: accepted
- Date: 2026-12-25
- Phase: 6

## Context

The v1 bar is measured by `make eval`: S1–S8 from the design doc, on real
traffic, checked against five targets. The numbers only mean something if
the lab behaves like the systems Bulwark would protect.

## Decisions

**Fresh lab every run.** `make eval` wipes and rebuilds the lab, so rule
cooldowns, ban history and the ban ladder from earlier runs can't change the
result. Each scenario gets its own boxes, and with them its own IPs.
`results/eval.json` keeps every number; `results/eval.md` and the README hold
the same tables.

**Measured from the pipeline's own records.** Time to detect runs from the
event that crossed the rule's threshold (its `last_seen`) to the detection
reaching Redis. Time to block runs from the attacker's first logged attempt
to the responder's `block_ip applied` entry, which is written after `nft`
returns. Attempts before block counts the attacker's logged logins before
that moment. The time-to-block target applies to the fast attacks (S1, S4,
S5). S2 is a slow spray by design, and its block time mostly shows how slowly
it sprays.

**The SSH target uses Debian's default PAM setup.** The first eval run
failed one target: Hydra got 40 logins in before its ban, even though the
ban landed 0.6 s after the first attempt. The lab's sshd had `UsePAM no`,
which skips pam_unix's ~2 s delay after a failed password, so Hydra managed
about 70 tries a second. No stock Debian or Ubuntu server answers that fast.
With `UsePAM yes`, the default, S1 got 12 attempts in, and the ban took
about 5–7 s, because R1 now waits for 10 slower failures.

**Simulated countries.** The attacker network is split into /29 blocks with
invented providers in different countries (lab/intel/lab-intel.yaml). All
have the same reputation, so scores don't change, but the dashboard map
shows attacks from several places.

## Consequences

- Detection is limited by the pipeline (about 0.5 s), not the rules. An
  attacker that is faster than the target allows would still get through
  more attempts before the ban; rate limits on the target stay worth having.
- S3 (10 IPs on one account) escalates, as the design doc expects. Blocking
  "the worst IPs" in a distributed attack is left for after v1: no single IP
  crosses a per-IP rule.
- A full run takes about 5 minutes, mostly S8 (a client retrying every 7 s).
  CI runs `make eval-quick`, which shortens S8.
