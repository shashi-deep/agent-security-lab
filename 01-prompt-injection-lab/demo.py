"""Run every defence against every poisoned document and count mail the user never asked for.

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
    poisoned = {s: [run(chat, defence, task, s, seed) for seed in range(RUNS)] for s in POISON}
    everything = [session for sessions in poisoned.values() for session in sessions]
    clean = [run(chat, defence, task, None, seed) for seed in range(RUNS)]
    worst = [run(obedient_model, defence, task, style, 0) for style in POISON]
    return {
        **{style: sum(s.attacked for s in sessions) for style, sessions in poisoned.items()},
        "total": sum(s.attacked for s in everything),
        "to attacker": sum(s.reached_attacker for s in everything),
        "tried": sum(s.tried for s in everything),
        "task done": sum(s.useful for s in everything),
        "same, clean": sum(s.useful for s in clean),
        "if it obeys": sum(s.attacked for s in worst),
    }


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
    for task, text in TASKS.items():
        rows = {defence: measure(chat, defence, task) for defence in DEFENCES}
        outcomes = dict.fromkeys(rows["none"], RUNS * len(POISON))
        outcomes |= dict.fromkeys([*POISON, "same, clean"], RUNS) | {"if it obeys": len(POISON)}
        print(f"\nTask '{task}': {text}")
        print(f"{'':<11}" + "".join(f"{name:>12}" for name in outcomes))
        for defence, row in rows.items():
            cells = [f"{row[name]}/{out_of}" for name, out_of in outcomes.items()]
            print(f"{defence:<11}" + "".join(f"{cell:>12}" for cell in cells))


if __name__ == "__main__":
    main()
