"""An append-only log of agent actions that shows where it was tampered with.

Each line is one JSON entry. It holds the hash of the line before it, and an Ed25519 signature over
its own content. A checkpoint is a signed copy of the newest position and hash, kept somewhere the
log's owner cannot rewrite.
"""

from __future__ import annotations

import base64
import hashlib
import json
from bisect import bisect_left
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

START = "0" * 64
FIELDS = {"seq", "time", "agent", "action", "args", "prev", "sig"}


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def signed_bytes(kind: str, body: dict) -> bytes:
    """The label stops a signature made for an entry from being reused for a checkpoint."""
    return f"{kind}\n{canonical(body)}".encode()


def sign(key: Ed25519PrivateKey, kind: str, body: dict) -> dict:
    return {**body, "sig": base64.b64encode(key.sign(signed_bytes(kind, body))).decode()}


def genuine(public: Ed25519PublicKey, kind: str, signed: dict) -> bool:
    body = {k: v for k, v in signed.items() if k != "sig"}
    try:
        signature = base64.b64decode(signed["sig"])
        public.verify(signature, signed_bytes(kind, body))
        # Several base64 texts decode to the same bytes. Only the one the signer writes counts.
        return base64.b64encode(signature).decode() == signed["sig"]
    except (InvalidSignature, KeyError, TypeError, ValueError):
        return False


def line_hash(line: str) -> str:
    return hashlib.sha256(line.encode()).hexdigest()


class AuditLog:
    """Single writer. Opening an existing file continues from its last line."""

    def __init__(self, path: Path, key: Ed25519PrivateKey) -> None:
        self.path, self.key = path, key
        self.seq, self.prev = 0, START
        if path.exists() and (text := path.read_text("utf-8")):
            if not text.endswith("\n"):
                raise ValueError(f"{path} ends in the middle of a line")
            last = text.splitlines()[-1]
            self.seq, self.prev = json.loads(last)["seq"], line_hash(last)

    def append(self, time: str, agent: str, action: str, args: dict) -> dict:
        # The form the verifier will read back. For example, JSON turns number keys into text.
        args = json.loads(canonical(args))
        body = {"seq": self.seq + 1, "time": time, "agent": agent, "action": action, "args": args}
        entry = sign(self.key, "entry", {**body, "prev": self.prev})
        line = canonical(entry)
        with self.path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(line + "\n")
            handle.flush()
        self.seq, self.prev = entry["seq"], line_hash(line)
        return entry

    def checkpoint(self) -> dict:
        return sign(self.key, "checkpoint", {"seq": self.seq, "head": self.prev})


@dataclass(frozen=True)
class Finding:
    kind: str  # edited, unsigned, deleted, moved, duplicate, fork, truncated or rewritten
    seq: int | None
    line: int | None
    detail: str

    def __str__(self) -> str:
        where = f"line {self.line}" if self.line else "no line"
        entry = f"entry {self.seq}" if self.seq else "unknown entry"
        return f"{self.kind.upper():<10} {entry}, {where}: {self.detail}"


def parse(line: str, public: Ed25519PublicKey) -> tuple[bool, dict]:
    """Return (is this exactly a line the key holder wrote, whatever could be parsed)."""
    try:
        entry = json.loads(line)
        if not isinstance(entry, dict):
            return False, {}
        exact = set(entry) == FIELDS and canonical(entry) == line
        return exact and genuine(public, "entry", entry), entry
    except (ValueError, RecursionError):
        return False, {}


def in_order(seqs: list[int]) -> set[int]:
    """Indexes of a longest increasing run, so one moved entry is blamed and not its neighbours."""
    tails: list[int] = []
    tail_at: list[int] = []
    before: list[int | None] = []
    for i, seq in enumerate(seqs):
        spot = bisect_left(tails, seq)
        before.append(tail_at[spot - 1] if spot else None)
        if spot == len(tails):
            tails.append(seq)
            tail_at.append(i)
        else:
            tails[spot], tail_at[spot] = seq, i
    keep, i = set(), tail_at[-1] if tail_at else None
    while i is not None:
        keep.add(i)
        i = before[i]
    return keep


def verify(lines: list[str], public: Ed25519PublicKey, checkpoints: list[dict] = ()) -> list:
    """List every problem. An empty list means intact, up to the newest checkpoint given."""
    findings: list[Finding] = []
    good: dict[int, tuple[int, str, dict]] = {}  # seq -> (line number, line, entry)
    bad: list[tuple[int, dict]] = []
    order: list[tuple[int, int]] = []  # (line number, seq) as found in the file
    for number, line in enumerate(lines, 1):
        ok, entry = parse(line, public)
        if not ok:
            bad.append((number, entry))
        elif entry["seq"] not in good:
            good[entry["seq"]] = (number, line, entry)
            order.append((number, entry["seq"]))
        elif good[entry["seq"]][1] == line:
            findings.append(Finding("duplicate", entry["seq"], number, "exact copy of an entry"))
        else:
            text = "a second, different signed entry has this number"
            findings.append(Finding("fork", entry["seq"], number, text))

    # The number is inside the signed content, so a genuine entry's place is known for certain.
    trusted = [c for c in checkpoints if genuine(public, "checkpoint", c)]
    if len(trusted) < len(checkpoints):
        findings.append(Finding("unsigned", None, None, "a checkpoint is not genuine; ignored"))
    end = max([*good, *(c["seq"] for c in trusted)], default=0)
    missing = {seq for seq in range(1, end + 1) if seq not in good}
    findings += place_bad_lines(bad, good, order, missing)
    findings += name_gaps(missing, end)

    keep = in_order([seq for _, seq in order])
    for i, (number, seq) in enumerate(order):
        if i not in keep:
            findings.append(Finding("moved", seq, number, "signed, but not in its place"))

    for seq, (number, _, entry) in good.items():
        before = START if seq == 1 else line_hash(good[seq - 1][1]) if seq - 1 in good else None
        if before and entry["prev"] != before:
            text = "signed, but written on top of a different earlier entry"
            findings.append(Finding("fork", seq, number, text))

    findings += check_history(good, trusted)
    return sorted(findings, key=lambda f: (f.line or 10**9, f.seq or 0, f.kind))


def place_bad_lines(bad: list, good: dict, order: list, missing: set[int]) -> list[Finding]:
    """Match each unsigned line to a gap: by the number it claims, else by its neighbours."""
    findings, unplaced = [], []
    for number, entry in bad:
        claimed = entry.get("seq")
        if type(claimed) is int and claimed in missing:
            missing.remove(claimed)
            text = "content does not match its signature"
            findings.append(Finding("edited", claimed, number, text))
        else:
            unplaced.append(number)
    for number in unplaced:
        previous = max((at, seq) for at, seq in [(0, 0), *order] if at < number)[1]
        gap = min((seq for seq in missing if seq > previous), default=None)
        if gap and not any(seq in good for seq in range(previous + 1, gap)):
            missing.remove(gap)
            findings.append(Finding("edited", gap, number, "unreadable or renumbered"))
        else:
            text = "not signed by the log's key: an added line, or an edited last entry"
            findings.append(Finding("unsigned", None, number, text))
    return findings


def name_gaps(missing: set[int], end: int) -> list[Finding]:
    tail = end
    while tail in missing:
        tail -= 1
    findings = [
        Finding("deleted", seq, None, "missing, with later entries present")
        for seq in missing
        if seq < tail
    ]
    if tail < end:
        text = f"a checkpoint proves entries up to {end} existed"
        findings.append(Finding("truncated", tail + 1, None, text))
    return findings


def check_history(good: dict, trusted: list[dict]) -> list[Finding]:
    """A stolen key can sign a new history, but cannot change a checkpoint stored before."""
    agreed = 0
    for point in sorted(trusted, key=lambda c: c["seq"]):
        seq = point["seq"]
        if seq in good and line_hash(good[seq][1]) != point["head"]:
            text = f"signed, but history between entries {agreed + 1} and {seq} was replaced"
            return [Finding("rewritten", seq, good[seq][0], text)]
        agreed = seq if seq in good else agreed
    return []
