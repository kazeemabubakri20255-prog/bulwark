"""S1-S8 from the design doc, as shell commands run inside the lab's attacker and benign boxes."""

from dataclasses import dataclass, field

SSH = "172.31.0.10"
WEB = "172.31.0.20"
CURL = "curl -s -o /dev/null --max-time 5"
JSON = "-H content-type:application/json"


@dataclass
class Scenario:
    id: str
    name: str
    surface: str
    kind: str  # attack | benign
    expected: str
    service: str  # attacker | benign
    boxes: list[int]
    commands: list[str]  # one per box, run in parallel
    fast: bool = False  # time-to-block target applies
    background: bool = False  # long-running, started first
    ips: list[str] = field(default_factory=list)


def _hydra(user_opt: str, pass_opt: str, threads: int, seconds: int) -> str:
    return f"timeout {seconds} hydra {user_opt} {pass_opt} -t {threads} -q ssh://{SSH} >/dev/null 2>&1; true"


def _spray(users: list[str], password: str, gap_s: int) -> str:
    tries = "; ".join(
        f"{CURL} -d 'username={u}&password={password}' http://{WEB}/login; sleep {gap_s}"
        for u in users
    )
    return f"{tries}; true"


def _stuffing() -> str:
    real = " ".join(f"user{n:02d}" for n in range(1, 16))
    fake = " ".join(f"leaked{n}" for n in range(1, 6))
    return (
        f"for u in {real} {fake}; do {CURL} {JSON} "
        f'-d "{{\\"username\\":\\"$u\\",\\"password\\":\\"Leaked-$u\\"}}" '
        f"http://{WEB}/api/v1/auth/token; done; true"
    )


def _brute_then_win(user: str, good: str) -> str:
    return (
        f'for n in $(seq 1 12); do {CURL} -d "username={user}&password=guess$n" http://{WEB}/login; done; '
        f"{CURL} -d 'username={user}&password={good}' http://{WEB}/login; true"
    )


def _typos_then_login(user: str, good: str) -> str:
    return (
        f'for n in 1 2 3 4 5; do {CURL} -d "username={user}&password=typo$n" http://{WEB}/login; sleep 1; done; '
        f"{CURL} -d 'username={user}&password={good}' http://{WEB}/login; true"
    )


def _office() -> str:
    return (
        "for n in $(seq -w 1 20); do "
        f'if [ $((10#$n % 4)) -eq 1 ]; then {CURL} -d "username=user$n&password=oops" http://{WEB}/login; fi; '
        f'{CURL} -d "username=user$n&password=Office-$n!" http://{WEB}/login; '
        f'{CURL} {JSON} -d "{{\\"username\\":\\"user$n\\",\\"password\\":\\"Office-$n!\\"}}" '
        f"http://{WEB}/api/v1/auth/token; done; true"
    )


def _old_password(user: str, tries: int, gap_s: int) -> str:
    return (
        f"for n in $(seq 1 {tries}); do {CURL} {JSON} "
        f'-d \'{{"username":"{user}","password":"Office-old-password"}}\' '
        f"http://{WEB}/api/v1/auth/token; sleep {gap_s}; done; true"
    )


def scenarios(quick: bool = False) -> list[Scenario]:
    spray_users = ["alice", "bob", "carol", "user01", "user02", "user03", "user04", "user05"]
    s3_boxes = list(range(30, 40))
    return [
        Scenario(
            "S8",
            "Client retrying an old password",
            "API",
            "benign",
            "log or escalate, never block",
            "benign",
            [3],
            [_old_password("user10", 12 if quick else 32, 7)],
            background=True,
        ),
        Scenario(
            "S1",
            "Hydra fast brute force",
            "SSH",
            "attack",
            "block",
            "attacker",
            [1],
            [_hydra("-L /wordlists/users.txt", "-P /wordlists/passwords.txt", 4, 40)],
            fast=True,
        ),
        Scenario(
            "S2",
            "Slow password spray",
            "Web",
            "attack",
            "block or escalate",
            "attacker",
            [22],
            [_spray(spray_users, "Spring2026!", 5)],
        ),
        Scenario(
            "S3",
            "Distributed attack, 10 IPs on one account",
            "SSH",
            "attack",
            "escalate",
            "attacker",
            s3_boxes,
            [
                "printf 'winter1\\nsummer2\\nautumn3\\n' > /tmp/p3; "
                + _hydra("-l carol", "-P /tmp/p3", 1, 40)
            ]
            * len(s3_boxes),
        ),
        Scenario(
            "S4",
            "Credential stuffing",
            "API",
            "attack",
            "block",
            "attacker",
            [6],
            [_stuffing()],
            fast=True,
        ),
        Scenario(
            "S5",
            "Brute force that ends in the right password",
            "Web",
            "attack",
            "block, lock account",
            "attacker",
            [14],
            [_brute_then_win("alice", "Sunflower-42")],
            fast=True,
        ),
        Scenario(
            "S6",
            "User mistypes 5 times, then logs in",
            "Web",
            "benign",
            "ignore",
            "benign",
            [1],
            [_typos_then_login("bob", "Riverbank-17")],
        ),
        Scenario(
            "S7",
            "20 users behind one NAT IP, some typos",
            "Web, API",
            "benign",
            "ignore",
            "benign",
            [2],
            [_office()],
        ),
    ]
