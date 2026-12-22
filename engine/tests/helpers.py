"""Builders for synthetic AuthEvents and the S1-S8 scenarios from the design doc."""

from __future__ import annotations

import itertools
from pathlib import Path

from bulwark_engine.engine import DetectionEngine
from bulwark_engine.events import Event
from bulwark_engine.rules import load_rules

RULES_DIR = Path(__file__).resolve().parents[1] / "rules"
T0 = 1_800_000_000.0  # a fixed event-time origin keeps tests deterministic
_ids = itertools.count()

VALID = {"root", "alice", "bob", "carol", "dave"} | {f"user{n:02d}" for n in range(1, 31)}


def ev(t: float, ip: str = "203.0.113.10", user: str = "root", outcome: str = "failure",
       surface: str = "ssh") -> Event:
    exists = user in VALID
    if outcome == "failure" and not exists:
        outcome = "invalid_user"
    return Event(
        event_id=f"e{next(_ids):06d}",
        ts=T0 + t,
        surface=surface,
        src_ip=ip,
        username=user,
        user_exists=exists,
        outcome=outcome,
        target_host="target-ssh" if surface == "ssh" else "target-web",
    )


def engine() -> DetectionEngine:
    return DetectionEngine(load_rules(RULES_DIR))


def run(events) -> list:
    eng = engine()
    out = []
    for e in sorted(events, key=lambda e: e.ts):
        out.extend(eng.process(e))
    return out


def fired(detections) -> set[str]:
    return {d.rule_id for d in detections}


# ----- scenarios (same IDs as the design doc) -----

def s1_fast_ssh_bruteforce(ip="203.0.113.10"):
    """Hydra: 8 usernames x 8 passwords, ~10 attempts/second."""
    users = ["root", "admin", "test", "oracle", "ubuntu", "alice", "guest", "postgres"]
    return [ev(i * 0.1, ip, u) for i, (u, _) in enumerate(itertools.product(users, range(8)))]


def s2_slow_spray(ip="198.51.100.20"):
    """One try per user per minute, 40 usernames, two passwords: paced to dodge R1."""
    users = [f"user{n:02d}" for n in range(1, 21)] + [f"staff{n}" for n in range(20)]
    events = []
    for round_ in range(2):
        for i, u in enumerate(users):
            events.append(ev(round_ * 2400 + i * 60, ip, u, surface="web"))
    return events


def s3_distributed(target="carol"):
    """10 IPs, 3 tries each on one account, spread over 5 minutes."""
    return [
        ev(n * 30 + k * 5, f"192.0.2.{n + 1}", target)
        for n in range(10)
        for k in range(3)
    ]


def s4_credential_stuffing(ip="198.51.100.40"):
    """15 real accounts and 5 unknown ones, one try each, through the API."""
    real = [ev(i * 2, ip, f"user{i + 1:02d}", surface="api") for i in range(15)]
    fake = [ev(40 + i * 2, ip, f"leaked{i}", surface="api") for i in range(5)]
    return real + fake


def s5_bruteforce_then_success(ip="203.0.113.50"):
    """12 wrong passwords for alice, then the right one."""
    tries = [ev(i * 1.5, ip, "alice", surface="web") for i in range(12)]
    return tries + [ev(20, ip, "alice", "success", surface="web")]


def s6_typo_user(ip="100.64.1.5"):
    """A real user mistypes 5 times in two minutes, then gets in."""
    return [ev(i * 20, ip, "bob", surface="web") for i in range(5)] + [
        ev(110, ip, "bob", "success", surface="web")
    ]


def s7_office_nat(ip="100.64.9.9"):
    """20 staff behind one NAT IP log in over 10 minutes; 5 of them typo once first."""
    events = []
    for n in range(20):
        user = f"user{n + 1:02d}"
        t = n * 25
        if n % 4 == 0:  # 5 users typo
            events.append(ev(t, ip, user, surface="web"))
        events.append(ev(t + 8, ip, user, "success", surface="web"))
    return events


def s8_retry_loop(ip="100.64.3.3"):
    """A forgotten script retries an old password every 30 s for 2 hours."""
    return [ev(i * 30, ip, "dave", surface="api") for i in range(240)]
