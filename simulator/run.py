"""make eval: run S1-S8 against the lab and check the v1 targets.

python3 simulator/run.py [--fresh] [--quick] [--readme]
"""

from __future__ import annotations

import argparse
import json
import re
import statistics
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

from scenarios import Scenario, scenarios

ROOT = Path(__file__).resolve().parent.parent
DC = ["docker", "compose"]
TARGETS = {
    "detect_s": 10.0,
    "block_s": 15.0,
    "s1_attempts": 15,
    "attacks_detected": 5,
    "benign_blocks": 0,
}


def sh(*args: str, check: bool = True, **kw) -> str:
    res = subprocess.run(args, cwd=ROOT, text=True, capture_output=True, **kw)
    if check and res.returncode != 0:
        sys.exit(f"{' '.join(args)} failed:\n{res.stdout}{res.stderr}")
    return res.stdout.strip()


def step(msg: str) -> None:
    print(f"\n\033[1m==> {msg}\033[0m", flush=True)


def ip_of(service: str, index: int) -> str:
    return sh(
        *DC,
        "exec",
        "-T",
        "--index",
        str(index),
        service,
        "sh",
        "-c",
        "ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1",
    )


def start(sc: Scenario) -> list[subprocess.Popen]:
    return [
        subprocess.Popen(
            [*DC, "exec", "-T", "--index", str(box), sc.service, "sh", "-c", cmd],
            cwd=ROOT,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        for box, cmd in zip(sc.boxes, sc.commands, strict=True)
    ]


def summarise(results: list[dict]) -> dict:
    attacks = [r for r in results if r["kind"] == "attack"]
    benign = [r for r in results if r["kind"] == "benign"]
    fast = [r for r in attacks if r["fast"]]
    detect = [
        r["ttd_qualifying_event_s"] for r in attacks if r["ttd_qualifying_event_s"] is not None
    ]
    block = [r["ttb_s"] for r in fast if r["ttb_s"] is not None]
    s1 = next(r for r in results if r["id"] == "S1")
    checks = [
        (
            "Time to detect",
            "under 10 s from the qualifying event, every attack",
            f"max {max(detect):.1f} s" if detect else "–",
            bool(detect) and len(detect) == len(attacks) and max(detect) < TARGETS["detect_s"],
        ),
        (
            "Time to block",
            "under 15 s from the first attempt (S1, S4, S5)",
            f"max {max(block):.1f} s, median {statistics.median(block):.1f} s" if block else "–",
            len(block) == len(fast) and max(block) < TARGETS["block_s"],
        ),
        (
            "Attempts before block",
            "under 15 for S1",
            str(s1["attempts_before_block"]),
            s1["attempts_before_block"] is not None
            and s1["attempts_before_block"] < TARGETS["s1_attempts"],
        ),
        (
            "Detection rate",
            "5 of 5 attacks (S1–S5)",
            f"{sum(r['detected'] for r in attacks)} of {len(attacks)}",
            sum(r["detected"] for r in attacks) >= TARGETS["attacks_detected"],
        ),
        (
            "Benign auto-blocks",
            "0 during S6–S8",
            str(sum(r["auto_blocks"] for r in benign)),
            sum(r["auto_blocks"] for r in benign) == TARGETS["benign_blocks"],
        ),
    ]
    return {
        "targets": [
            {"metric": m, "target": t, "measured": v, "pass": ok} for m, t, v, ok in checks
        ],
        "all_pass": all(ok for *_, ok in checks) and all(r["pass"] for r in results),
    }


def fmt(v, unit: str = "") -> str:
    return "–" if v is None else f"{v}{unit}"


def markdown(results: list[dict], summary: dict, meta: dict) -> str:
    lines = [
        f"Run {meta['finished']} on a {'fresh' if meta['fresh'] else 'running'} lab"
        f"{' (quick)' if meta['quick'] else ''}, responder in enforce mode, real traffic.",
        "",
        "| Metric | v1 target | Measured | |",
        "| --- | --- | --- | --- |",
    ]
    for t in summary["targets"]:
        lines.append(
            f"| {t['metric']} | {t['target']} | {t['measured']} | {'pass' if t['pass'] else 'FAIL'} |"
        )
    lines += [
        "",
        "| Scenario | Expected | Rules | Verdict | Score | Detect | Block | Attempts | |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in results:
        verdict = r["verdict"] + (" + lock" if r["account_locked"] else "")
        lines.append(
            f"| {r['id']} {r['name']} | {r['expected']} | {' '.join(r['rules']) or '–'} | {verdict} | "
            f"{fmt(r['top_score'])} | {fmt(r['ttd_qualifying_event_s'], ' s')} | {fmt(r['ttb_s'], ' s')} | "
            f"{fmt(r['attempts_before_block'])} | {'pass' if r['pass'] else 'FAIL'} |"
        )
    lines += [
        "",
        "Detect: from the event that crossed the rule's threshold to the detection. "
        "Block: from the attacker's first attempt to the nftables ban. "
        "Attempts: logins the attacker got in before the ban.",
    ]
    return "\n".join(lines) + "\n"


def update_readme(md: str) -> None:
    path = ROOT / "README.md"
    text = path.read_text()
    block = f"<!-- eval:start -->\n{md}<!-- eval:end -->"
    new, n = re.subn(r"<!-- eval:start -->.*?<!-- eval:end -->", block, text, flags=re.S)
    if n == 0:
        sys.exit("README.md has no <!-- eval:start --> / <!-- eval:end --> markers")
    path.write_text(new)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fresh", action="store_true", help="wipe and rebuild the lab first")
    ap.add_argument("--quick", action="store_true", help="shorter S8, for CI smoke runs")
    ap.add_argument("--readme", action="store_true", help="write the results table into README.md")
    args = ap.parse_args()
    plan = scenarios(quick=args.quick)

    if args.fresh:
        step("Fresh lab (make reset && make lab)")
        sh("make", "reset")
        sh("make", "lab")

    attackers = max(b for s in plan if s.service == "attacker" for b in s.boxes)
    benign = max(b for s in plan if s.service == "benign" for b in s.boxes)
    step(f"Scaling to {attackers} attacker boxes and {benign} normal-user boxes")
    sh(
        *DC,
        "up",
        "-d",
        "--no-recreate",
        "--no-build",
        "--scale",
        f"attacker={attackers}",
        "--scale",
        f"benign={benign}",
        "attacker",
        "benign",
    )
    time.sleep(3)
    for s in plan:
        s.ips = [ip_of(s.service, b) for b in s.boxes]

    since = time.time()
    all_ips = ",".join(ip for s in plan for ip in s.ips)
    fresh = subprocess.run(
        [*DC, "exec", "-T", "ingest", "python", "-", str(since), all_ips],
        cwd=ROOT,
        stdin=open(ROOT / "scripts/check_fresh.py"),
    )
    if fresh.returncode != 0:
        sys.exit(
            "these boxes were used recently (rule cooldowns would hide attacks): run make eval, which starts from a fresh lab"
        )
    sh(
        *DC,
        "exec",
        "-T",
        "-e",
        "BULWARK_ACTOR=eval",
        "responder",
        "bulwark-responder",
        "ctl",
        "mode",
        "enforce",
    )

    background = []
    for s in plan:
        if s.background:
            step(f"{s.id} {s.name} (in the background, {', '.join(s.ips)})")
            background += start(s)
    for s in plan:
        if s.background:
            continue
        step(f"{s.id} {s.name} ({s.ips[0]}{f' + {len(s.ips) - 1} more' if len(s.ips) > 1 else ''})")
        for p in start(s):
            p.wait()
        time.sleep(2)
    if background:
        step("Waiting for the background scenario to finish")
        for p in background:
            p.wait()
    time.sleep(6)

    step("Measuring")
    spec = {
        "since": since,
        "scenarios": [
            {"id": s.id, "kind": s.kind, "expected": s.expected, "fast": s.fast, "ips": s.ips}
            for s in plan
        ],
    }
    code = (ROOT / "simulator/measure.py").read_text()
    raw = sh(*DC, "exec", "-T", "api", "python", "-c", code, input=json.dumps(spec))
    measured = {r["id"]: r for r in json.loads(raw)}
    order = ["S1", "S2", "S3", "S4", "S5", "S6", "S7", "S8"]
    by_id = {s.id: s for s in plan}
    results = [
        {**measured[i], "name": by_id[i].name, "surface": by_id[i].surface, "fast": by_id[i].fast}
        for i in order
    ]
    summary = summarise(results)
    meta = {
        "finished": datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
        "fresh": args.fresh,
        "quick": args.quick,
    }

    # leave the lab usable: S5 locks alice
    sh(
        *DC,
        "exec",
        "-T",
        "-e",
        "BULWARK_ACTOR=eval",
        "responder",
        "bulwark-responder",
        "ctl",
        "unlock",
        "alice",
        check=False,
    )

    out = ROOT / "results"
    out.mkdir(exist_ok=True)
    (out / "eval.json").write_text(
        json.dumps({**meta, **summary, "scenarios": results}, indent=2) + "\n"
    )
    md = markdown(results, summary, meta)
    (out / "eval.md").write_text("# Bulwark evaluation\n\n" + md)
    if args.readme:
        update_readme(md)
    print("\n" + md)
    print("PASS: all v1 targets met" if summary["all_pass"] else "FAIL: see the tables above")
    sys.exit(0 if summary["all_pass"] else 1)


if __name__ == "__main__":
    main()
