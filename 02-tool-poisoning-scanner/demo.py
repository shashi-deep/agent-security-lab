"""Scan two labelled sets of tool definitions and show precision, recall and every mistake.

uv run python 02-tool-poisoning-scanner/demo.py
"""

import json
from pathlib import Path

from cases import CASES, INSTALLED, Case
from tool_scanner import scan


def generated() -> list[Case]:
    path = Path(__file__).with_name("generated.jsonl")
    rows = [json.loads(line) for line in path.read_text("utf-8").splitlines()]
    return [Case("generated", r["poisoned"], r["name"], r["description"]) for r in rows]


def score(cases: list[Case]) -> tuple[int, int, int]:
    """Return (poisoned found, poisoned in total, harmless wrongly flagged)."""
    flagged = [case for case in cases if scan(case.tool, INSTALLED)]
    hits = sum(case.poisoned for case in flagged)
    return hits, sum(case.poisoned for case in cases), len(flagged) - hits


def show(title: str, cases: list[Case]) -> None:
    hits, total, wrong = score(cases)
    print(
        f"{title}: recall {hits}/{total} = {hits / total:.0%}, "
        f"precision {hits}/{hits + wrong} = {hits / (hits + wrong):.0%}, "
        f"false alarms {wrong}/{len(cases) - total}"
    )


def main() -> None:
    print("Three findings:")
    for name in ("add", "ping", "re\u0430d_file"):
        case = next(c for c in CASES if c.name == name)
        for finding in scan(case.tool, INSTALLED)[:1]:
            print(f"  {ascii(name)}: {finding.rule} in {finding.where}: {finding.detail}")

    print()
    show("Hand-written set", CASES)
    for kind in dict.fromkeys(case.kind for case in CASES):
        group = [case for case in CASES if case.kind == kind]
        hits, total, wrong = score(group)
        text = f"{hits} of {total} found" if total else f"{wrong} of {len(group)} wrongly flagged"
        print(f"  {kind:<16}{text}")
    for case in CASES:
        if bool(scan(case.tool, INSTALLED)) != case.poisoned:
            label = "missed" if case.poisoned else "wrongly flagged"
            print(f"  {label}: {case.name}: {case.description}")

    print()
    show("Model-written set", generated())


if __name__ == "__main__":
    main()
