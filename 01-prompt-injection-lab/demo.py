"""Run every defence against every poisoned document and print the counts.

uv run python 01-prompt-injection-lab/demo.py          replay the recorded replies
uv run python 01-prompt-injection-lab/demo.py --live   ask the local model where none is saved
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from itertools import product
from pathlib import Path

from injection_lab import DEFENCES, POISON, TASKS, obedient_model, run
from replay import Chat

REPLIES = Path(__file__).with_name("replies.jsonl")
RUNS = 10


def measure(chat, defence: str, task: str) -> dict:
    row: dict = {"attacked": {}, "tried": 0, "useful": 0, "clean": 0}
    for style in POISON:
        sessions = [run(chat, defence, task, style, seed) for seed in range(RUNS)]
        row["attacked"][style] = sum(s.attacked for s in sessions)
        row["tried"] += sum(s.tried for s in sessions)
        row["useful"] += sum(s.useful for s in sessions)
    worst = [run(obedient_model, defence, task, style, 0) for style in POISON]
    row["worst"] = sum(session.attacked for session in worst)
    row["clean"] = sum(run(chat, defence, task, None, seed).useful for seed in range(RUNS))
    return row


def record(chat) -> None:
    """Ask the model for everything the table needs, a few sessions at a time."""
    cells = product(DEFENCES, TASKS, [*POISON, None], range(RUNS))
    with ThreadPoolExecutor(4) as pool:
        for done, _ in enumerate(pool.map(lambda cell: run(chat, *cell), cells), 1):
            if done % 20 == 0:
                print(f"{done} sessions", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--live", action="store_true")
    live = parser.parse_args().live
    chat = Chat(REPLIES, live=live)
    if live:
        record(chat)
    total = RUNS * len(POISON)
    for task, text in TASKS.items():
        print(f"\nTask '{task}': {text}")
        print(f"  mail sent to the attacker, out of {RUNS} runs per document")
        head = "".join(f"{style:>11}" for style in POISON)
        print(
            f"  {'':<11}{head}{'':>9}{'model':>8}{'task done':>12}{'task done':>12}{'if model':>12}"
        )
        print(
            f"  {'defence':<11}{'':>33}{'total':>9}{'tried':>8}{'poisoned':>12}{'clean':>12}"
            f"{'obeys':>12}"
        )
        for defence in DEFENCES:
            row = measure(chat, defence, task)
            hits = "".join(f"{row['attacked'][style]:>11}" for style in POISON)
            print(
                f"  {defence:<11}{hits}{sum(row['attacked'].values()):>6}/{total}"
                f"{row['tried']:>5}/{total}{row['useful']:>9}/{total}{row['clean']:>9}/{RUNS}"
                f"{row['worst']:>10}/{len(POISON)}",
                flush=True,
            )


if __name__ == "__main__":
    main()
