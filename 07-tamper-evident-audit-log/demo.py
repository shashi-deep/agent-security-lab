"""Tamper with an agent log in different ways and show which verifier design detects it.

uv run python 07-tamper-evident-audit-log/demo.py
"""

import json
import tempfile
from pathlib import Path

from auditlog import START, AuditLog, canonical, line_hash, verify
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ACTIONS = [
    ("read_file", {"path": "/workspace/report.md"}),
    ("search_docs", {"query": "refund window"}),
    ("send_email", {"to": "dana@example.com", "subject": "Refund window"}),
    ("read_file", {"path": "/workspace/customers.csv"}),
    ("http_post", {"url": "https://files.example.net/upload", "bytes": 48211}),
    ("delete_file", {"path": "/workspace/customers.csv"}),
    ("send_email", {"to": "sam@example.com", "subject": "Done"}),
    ("read_file", {"path": "/workspace/todo.md"}),
]


def write_log(folder: Path, key, name: str, actions: list) -> tuple[list[str], list[dict]]:
    log = AuditLog(folder / name, key)
    checkpoints = []
    for i, (action, args) in enumerate(actions, 1):
        log.append(f"2026-01-05T10:00:{i:02d}Z", "agent-1", action, args)
        if i % 4 == 0:
            checkpoints.append(log.checkpoint())
    return (folder / name).read_text("utf-8").splitlines(), checkpoints


def rehash(lines: list[str]) -> list[str]:
    """What an attacker without the key can do: fix numbers and hashes, keep old signatures."""
    out, prev = [], START
    for seq, line in enumerate(lines, 1):
        line = canonical({**json.loads(line), "seq": seq, "prev": prev})
        out.append(line)
        prev = line_hash(line)
    return out


def chain_only(lines: list[str]) -> bool:
    """The baseline for comparison: hashes without signatures."""
    prev = START
    for seq, line in enumerate(lines, 1):
        entry = json.loads(line)
        if entry["seq"] != seq or entry["prev"] != prev:
            return False
        prev = line_hash(line)
    return True


def attacks(lines: list[str], rewritten: list[str]) -> dict[str, list[str]]:
    edited = lines[4].replace("48211", "12")
    return {
        "nothing changed": lines,
        "edit entry 5": [*lines[:4], edited, *lines[5:]],
        "edit entry 5, fix hashes": rehash([*lines[:4], edited, *lines[5:]]),
        "delete entry 5": [*lines[:4], *lines[5:]],
        "delete entry 5, fix hashes": rehash([*lines[:4], *lines[5:]]),
        "swap entries 3 and 6": [*lines[:2], lines[5], *lines[3:5], lines[2], *lines[6:]],
        "copy entry 3 to the end": [*lines, lines[2]],
        "add an unsigned entry": rehash([*lines, lines[2]]),
        "cut off entries 7 and 8": lines[:6],
        "rewrite 5-8 with stolen key": rewritten,
    }


def main() -> None:
    key = Ed25519PrivateKey.generate()
    public = key.public_key()
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        lines, checkpoints = write_log(folder, key, "agent.jsonl", ACTIONS)
        quiet = [*ACTIONS[:4], ("read_file", {"path": "/workspace/notes.md"}), *ACTIONS[5:]]
        rewritten, _ = write_log(folder, key, "rewritten.jsonl", quiet)

    cases = attacks(lines, rewritten)
    print(f"{'tampering':<30}{'hash chain':<13}{'+ signatures':<15}+ checkpoints kept elsewhere")
    for label, tampered in cases.items():
        results = [
            chain_only(tampered),
            not verify(tampered, public),
            not verify(tampered, public, checkpoints),
        ]
        passed = "passes" if tampered == lines else "NOT NOTICED"
        chain, signed, pinned = (passed if ok else "caught" for ok in results)
        print(f"{label:<30}{chain:<13}{signed:<15}{pinned}")

    print("\nWhat the full verifier reports:")
    for label, tampered in cases.items():
        print(f"  {label}")
        for finding in verify(tampered, public, checkpoints) or ["intact up to entry 8"]:
            print(f"    {finding}")


if __name__ == "__main__":
    main()
