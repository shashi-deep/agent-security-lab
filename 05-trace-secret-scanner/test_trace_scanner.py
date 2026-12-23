import json
import subprocess
import sys
from pathlib import Path

import pytest
from synthetic import (
    HARD,
    PLACES,
    PLAIN,
    all_text,
    any_value,
    card,
    harmless,
    iban,
    planted,
    trace,
)
from trace_scanner import Redactor

HERE = Path(__file__).parent


def clean(value, key=b"k"):
    return Redactor(key).value(value)


@pytest.mark.parametrize("kind", PLAIN)
def test_known_shapes_are_removed_everywhere(kind):
    rows = planted({kind: PLAIN[kind]}, 60, seed=11)
    assert {place for _, place, _, _ in rows} == set(PLACES)
    for _, place, secret, item in rows:
        assert secret in all_text(item)
        assert secret not in all_text(clean(item)), place


def test_known_gaps_are_still_gaps():
    """Not a goal, a record: if this fails, the README's list of misses is out of date."""
    kinds = {name: value for name, value in HARD.items() if name != "random secret, no cue"}
    rows = planted(kinds, 12, seed=12)
    assert all(secret in all_text(clean(item)) for _, _, secret, item in rows)


@pytest.mark.parametrize(
    "kind", ["git commit", "uuid", "sha-256 digest", "token counts", "auth error text",
             "git remote and packages", "inline image", "times and versions"],
)  # fmt: skip
def test_look_alikes_are_left_alone(kind):
    for name, _, item in harmless(60, seed=13):
        if name == kind:
            assert clean(item) == item


def test_only_the_secret_changes():
    before = trace("write to mira.novak@mail.example today", "tool result")
    after = clean(before)
    assert before != after
    assert all_text(after).replace("[email:", "").count("write to") == 1
    span_before = before["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
    span_after = after["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
    for name in ("traceId", "spanId", "name", "startTimeUnixNano"):
        assert span_before[name] == span_after[name]


def test_cleaning_twice_changes_nothing_more():
    for _, _, _, item in planted(PLAIN, 12, seed=14):
        once = clean(item)
        assert clean(once) == once


def test_same_value_gets_the_same_tag_within_one_key_only():
    text = "a.b@mail.example and a.b@mail.example and c.d@mail.example"
    first, _, second, _, third = clean(text).split(" ")
    assert first == second != third
    assert clean(text, key=b"other").split(" ")[0] != first


def test_values_under_a_secret_name_are_removed_whatever_they_look_like():
    plain = {"user": "ci", "password": "correct horse", "retry": 3, "auth": {"token": ["abcdefg"]}}
    expected = Redactor(b"k")
    masked = expected.value(plain)
    assert masked["user"] == "ci" and masked["retry"] == 3
    assert "correct horse" not in str(masked) and "abcdefg" not in str(masked)
    wrapped = clean(any_value(plain))
    assert "correct horse" not in str(wrapped) and "abcdefg" not in str(wrapped)
    assert "ci" in all_text(wrapped).split("\n")


def test_placeholders_stay_readable():
    for text in ("password: <your password>", "token=${TOKEN}", "api_key: None", "secret=****"):
        assert clean(text) == text


def test_checksums_decide_for_cards_and_ibans():
    import random

    rng = random.Random(5)
    good, bank = card(rng), iban(rng)
    assert clean(int(good)) != int(good)
    assert clean(good) != good and clean(bank) != bank
    bad = good[:-1] + str((int(good[-1]) + 1) % 10)
    assert clean(bad) == bad and clean(int(bad)) == int(bad)
    assert clean(bank[:-1] + str((int(bank[-1]) + 1) % 10)).startswith("DE")


def test_json_inside_json_inside_a_string():
    inner = json.dumps({"note": "mail a.b@mail.example"})
    outer = json.dumps([{"result": inner}])
    masked = clean(outer)
    assert "a.b@mail.example" not in masked
    assert json.loads(json.loads(masked)[0]["result"])["note"].startswith("mail [email:")


def test_command_line(tmp_path):
    path = tmp_path / "trace.json"
    path.write_text(json.dumps(trace("mail a.b@mail.example", "input message")), "utf-8")
    run = subprocess.run(
        [sys.executable, HERE / "trace_scanner.py", path], capture_output=True, text=True
    )
    assert run.returncode == 0 and "a.b@mail.example" not in run.stdout
    assert json.loads(run.stdout)["resourceSpans"]
    assert "'email': 1" in run.stderr
