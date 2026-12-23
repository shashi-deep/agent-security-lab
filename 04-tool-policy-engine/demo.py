"""Try to get calls past two engines that read the same policy.

uv run python 04-tool-policy-engine/demo.py
"""

from pathlib import Path

from bypasses import ATTEMPTS, NORMAL, QuickEngine
from policy_engine import Decision, Session, load_policy

POLICY = load_policy(Path(__file__).with_name("policy.toml").read_text("utf-8"))


def quick(steps: list) -> bool:
    engine, allowed = QuickEngine(POLICY), False
    for kind, tool, raw in steps:
        if kind == "approve":
            engine.approve(tool, raw)
        else:
            allowed = engine.allows(tool, raw)
    return allowed


def strict(steps: list) -> Decision:
    session, decision = Session(POLICY), None
    for kind, tool, raw in steps:
        decision = session.check(tool, raw)
        if kind == "approve":
            session.approve(decision.call_id)
    return decision


def main() -> None:
    for title, cases in (("Bypass attempts", ATTEMPTS), ("Normal work", NORMAL)):
        through = [0, 0]
        print(f"\n{title:<34}{'quick engine':<15}this engine")
        for label, steps in cases.items():
            loose, decision = quick(steps), strict(steps)
            through[0] += loose
            through[1] += decision.verdict == "allow"
            shown = "allow" if decision.verdict == "allow" else f"{decision.verdict}: "
            shown += "" if decision.verdict == "allow" else decision.reason
            print(f"  {label:<32}{'ALLOWED' if loose else 'refused':<15}{shown}")
        print(f"  {'allowed':<32}{f'{through[0]} of {len(cases)}':<15}{through[1]} of {len(cases)}")


if __name__ == "__main__":
    main()
