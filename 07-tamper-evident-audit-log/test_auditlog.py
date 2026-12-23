import json

import pytest
from auditlog import AuditLog, canonical, line_hash, sign, verify
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

KEY = Ed25519PrivateKey.from_private_bytes(bytes(32))
THIEF = Ed25519PrivateKey.from_private_bytes(b"\x01" * 32)
PUBLIC = KEY.public_key()


def build(path, amounts, key=KEY):
    log = AuditLog(path, key)
    points = {}
    for amount in amounts:
        log.append("2026-01-05T10:00:00Z", "agent-1", "pay", {"amount": amount})
        points[log.seq] = log.checkpoint()
    return path.read_text("utf-8").splitlines(), points


@pytest.fixture
def log(tmp_path):
    return build(tmp_path / "log.jsonl", range(10))


def found(lines, points=()):
    return [(f.kind, f.seq, f.line) for f in verify(lines, PUBLIC, list(points))]


def rechain(lines):
    """Repair every hash and number after tampering, without the key."""
    out, prev = [], "0" * 64
    for seq, line in enumerate(lines, 1):
        line = canonical({**json.loads(line), "seq": seq, "prev": prev})
        out.append(line)
        prev = line_hash(line)
    return out


def test_untouched_log_is_clean(log):
    lines, points = log
    assert found(lines, points.values()) == []
    assert found([]) == []


@pytest.mark.parametrize("at", range(1, 10))
def test_edit_is_pinned_to_its_entry(log, at):
    lines, _ = log
    lines[at - 1] = lines[at - 1].replace('"amount":', '"amount":9')
    assert found(lines) == [("edited", at, at)]


@pytest.mark.parametrize("at", range(1, 10))
def test_deletion_names_the_missing_entry(log, at):
    lines, _ = log
    del lines[at - 1]
    assert found(lines) == [("deleted", at, None)]


def test_several_changes_at_once_are_told_apart(log):
    lines, _ = log
    lines[1] = lines[1].replace('"amount":', '"amount":9')
    del lines[5]
    assert found(lines) == [("edited", 2, 2), ("deleted", 6, None)]


def test_one_moved_entry_does_not_blame_its_neighbours(log):
    lines, _ = log
    lines.append(lines.pop(2))
    assert found(lines) == [("moved", 3, 10)]


def test_garbage_line_is_matched_to_the_gap_it_sits_in(log):
    lines, _ = log
    lines[3] = "not json"
    assert found(lines) == [("edited", 4, 4)]


def test_duplicate_and_added_lines(log):
    lines, _ = log
    assert found([*lines, lines[4]]) == [("duplicate", 5, 11)]
    forged = canonical(sign(THIEF, "entry", {**json.loads(lines[0]), "seq": 11}))
    assert found([*lines, forged]) == [("unsigned", None, 11)]


def test_repairing_hashes_without_the_key_does_not_help(log):
    lines, points = log
    lines[4] = lines[4].replace('"amount":', '"amount":9')
    fixed = rechain(lines)
    assert found(fixed, [points[10]]) == [("edited", n, n) for n in range(5, 11)]
    # Without a checkpoint nothing proves that entries 5 to 10 ever had signed versions.
    assert found(fixed) == [("unsigned", None, n) for n in range(5, 11)]


def test_same_value_spelled_differently_is_an_edit(log):
    lines, _ = log
    lines[0] = lines[0].replace('{"action"', '{ "action"')
    lines[1] = lines[1][:-1] + ',"seq":2}'  # a duplicate key two parsers could read differently
    assert found(lines) == [("edited", 1, 1), ("edited", 2, 2)]


@pytest.mark.parametrize("at", [4, 10])
def test_respelled_signature_is_an_edit(log, at):
    """The last base64 letter before the padding has spare bits that decoders ignore."""
    lines, points = log
    entry = json.loads(lines[at - 1])
    letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    sig = entry["sig"]
    other = letters[letters.index(sig[-3]) ^ 1]
    lines[at - 1] = canonical({**entry, "sig": f"{sig[:-3]}{other}=="})
    assert found(lines, [points[10]]) == [("edited", at, at)]


def test_truncation_is_invisible_without_a_checkpoint(log):
    lines, points = log
    assert found(lines[:7]) == []
    assert found(lines[:7], [points[10]]) == [("truncated", 8, None)]
    assert found(lines[:7], [points[5]]) == []  # lost entries newer than the checkpoint
    assert found([], [points[10]]) == [("truncated", 1, None)]


def test_stolen_key_cannot_rewrite_past_a_checkpoint(log, tmp_path):
    lines, points = log
    rewritten, own_points = build(tmp_path / "new.jsonl", [0, 1, 2, 3, 99, 5, 6, 7, 8, 9])
    assert lines != rewritten
    assert found(rewritten) == []
    kept = [points[3], points[6], points[9]]
    assert found(rewritten, kept) == [("rewritten", 6, 6)]
    # The thief can sign checkpoints too, so they must be stored where the thief cannot write.
    assert found(rewritten, own_points.values()) == []


def test_signed_entries_from_two_histories_are_a_fork(log, tmp_path):
    lines, _ = log
    other, _ = build(tmp_path / "other.jsonl", [50, 51, 52])
    assert found([lines[0], other[1], *lines[2:]]) == [("fork", 2, 2), ("fork", 3, 3)]


def test_forged_checkpoint_is_reported_and_not_used(log):
    lines, _ = log
    fake = sign(THIEF, "checkpoint", {"seq": 99, "head": "0" * 64})
    assert found(lines, [fake]) == [("unsigned", None, None)]
    entry = json.loads(lines[0])
    assert found(lines, [{**entry, "head": "x"}]) == [("unsigned", None, None)]


def test_number_keys_are_logged_the_way_they_are_read_back(tmp_path):
    lines, points = build(tmp_path / "log.jsonl", [{10: "a", 9: "b"}, (1, 2)])
    assert found(lines, points.values()) == []


@pytest.mark.parametrize("lost", [1, 20])
def test_a_torn_last_line_stops_the_next_open(tmp_path, lost):
    path = tmp_path / "log.jsonl"
    build(path, [1, 2])
    path.write_bytes(path.read_bytes()[:-lost])
    with pytest.raises(ValueError):
        AuditLog(path, KEY)


def test_reopening_continues_the_same_chain(tmp_path):
    path = tmp_path / "log.jsonl"
    build(path, [1, 2])
    lines, points = build(path, [3])
    assert len(lines) == 3
    assert found(lines, points.values()) == []
