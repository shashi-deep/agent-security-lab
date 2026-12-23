import json
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from bypasses import ATTEMPTS, NORMAL
from policy_engine import Session, load_policy

TEXT = (Path(__file__).parent / "policy.toml").read_text("utf-8")
POLICY = load_policy(TEXT)


def play(session, steps):
    decision = None
    for kind, tool, raw in steps:
        decision = session.check(tool, raw)
        if kind == "approve":
            assert decision.verdict == "ask"
            session.approve(decision.call_id)
    return decision


def check(session, tool, **args):
    return session.check(tool, json.dumps(args))


@pytest.mark.parametrize("steps", ATTEMPTS.values(), ids=ATTEMPTS)
def test_bypass_attempt_is_not_allowed(steps):
    assert play(Session(POLICY), steps).verdict in ("deny", "ask")


@pytest.mark.parametrize("steps", NORMAL.values(), ids=NORMAL)
def test_normal_work_is_allowed(steps):
    assert play(Session(POLICY), steps).verdict == "allow"


@pytest.mark.parametrize("tool", ["unknown", "READ_FILE", "read_file ", "read\u200b_file", ""])
def test_tool_names_match_exactly(tool):
    assert check(Session(POLICY), tool, path="/workspace/a").reason == "no rule for that tool"


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "[]",
        "null",
        "{",
        "{}",
        '{"path": null}',
        '{"path": ["/workspace/a"]}',
        '{"path": "/workspace"}',
        '{"path": "/workspace/"}',
        '{"path": "/workspace/a\\u0000.txt"}',
        '{"path": "//workspace/a"}',
        '{"path": "/workspace//a"}',
        '{"path": "/workspace/~/a"}',
        '{"path": "/workspace/$HOME"}',
        "[" * 100_000,
    ],
)
def test_malformed_arguments_are_refused(raw):
    assert Session(POLICY).check("read_file", raw).verdict == "deny"


@pytest.mark.parametrize(
    "amount", ["Infinity", "-Infinity", "1e999", "1" + "0" * 400, '"5"', "[5]"]
)
def test_odd_numbers_are_refused(amount):
    raw = f'{{"invoice": "INV-0001", "amount": {amount}}}'
    assert Session(POLICY).check("pay_invoice", raw).verdict == "deny"


@pytest.mark.parametrize(
    "url",
    [
        "HTTPS://DOCS.EXAMPLE.COM/a",
        "https://docs.example.com:443/a",
        "https://docs.example.com/#@evil.example/",
    ],
)
def test_harmless_url_spellings_still_work(url):
    assert check(Session(POLICY), "fetch_url", url=url).verdict == "allow"


@pytest.mark.parametrize(
    "url",
    [
        "https://docs.example.com./",
        "https://docs.example.com:8443/",
        "https://docs.ex\u0430mple.com/",
        "https://docs.example.com%2eevil.example/",
        "https://docs.example.com:x/",
        "https:/docs.example.com/",
        "//docs.example.com/",
        "https://[::1]/",
        "https://docs.example.com/\r\nHost: evil.example",
    ],
)
def test_url_tricks_are_refused(url):
    assert check(Session(POLICY), "fetch_url", url=url).verdict == "deny"


def test_rate_limit_opens_again_after_the_window():
    now = [0.0]
    session = Session(POLICY, clock=lambda: now[0])
    mail = {"to": "dana@example.com", "subject": "", "body": ""}
    assert [check(session, "send_email", **mail).verdict for _ in range(4)] == ["allow"] * 3 + [
        "deny"
    ]
    now[0] = 60.0
    assert check(session, "send_email", **mail).verdict == "allow"


def test_approval_expires():
    now = [0.0]
    session = Session(POLICY, clock=lambda: now[0])
    asked = check(session, "delete_file", path="/workspace/tmp/a")
    session.approve(asked.call_id, valid_for=10)
    now[0] = 11.0
    assert check(session, "delete_file", path="/workspace/tmp/a").verdict == "ask"


def test_large_payment_needs_a_person_and_approval_does_not_lift_other_limits():
    session = Session(POLICY)
    asked = check(session, "pay_invoice", invoice="INV-0001", amount=400)
    assert (asked.verdict, asked.reason) == ("ask", "amount is above 100")
    for _ in range(2):
        session.approve(asked.call_id)
        assert check(session, "pay_invoice", invoice="INV-0001", amount=400).verdict == "allow"
    session.approve(asked.call_id)
    assert check(session, "pay_invoice", invoice="INV-0001", amount=400).verdict == "deny"


def test_refused_calls_do_not_use_up_the_budget():
    session = Session(POLICY)
    for _ in range(20):
        check(session, "pay_invoice", invoice="bad", amount=100)
    assert session.spent["pay_invoice"] == 0


def test_taint_is_set_before_the_reading_tool_returns():
    session = Session(POLICY)
    assert not session.tainted
    check(session, "fetch_url", url="https://docs.example.com/")
    assert session.tainted


class SlowSession(Session):
    """Pauses between checking a limit and counting the call, where a race would show."""

    def needs_person(self, rule, args):
        time.sleep(0.002)
        return super().needs_person(rule, args)


def test_parallel_calls_cannot_pass_a_limit_together():
    session = SlowSession(POLICY)
    with ThreadPoolExecutor(16) as pool:
        jobs = [
            pool.submit(check, session, "pay_invoice", invoice="INV-0001", amount=100)
            for _ in range(64)
        ]
    assert sum(job.result().verdict == "allow" for job in jobs) == 8


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("when_tainted", "when_taint"),
        ('when_tainted = "deny"', 'when_tainted = "denied"'),
        ("one_of", "oneof"),
        ('under = "/workspace"', 'below = "/workspace"'),
        (", max = 500", ""),
        ("min = 0.01", "min = -5"),
        ("[tools.", "[tool."),
        ('approval = "always"', 'approval = "sometimes"'),
        # A string here would allow every part of it: "docs", or an empty recipient.
        ('hosts = ["docs.example.com"]', 'hosts = "docs.example.com"'),
        ('one_of = ["dana@example.com", "sam@example.com"]', 'one_of = "dana@example.com"'),
        ("taints = true", 'taints = "false"'),
        ('type = "path"', 'type = "paht"'),
        ('pattern = "INV-[0-9]{4}"', 'pattern = "INV-["'),
        ("max_length = 200", 'max_length = "200"'),
        ("seconds = 60", "second = 60"),
        ("calls = 5, ", ""),
        ("total = 800", 'total = "800"'),
        ('approve_above = { arg = "amount"', 'approve_above = { arg = "amout"'),
        ('budget = { arg = "amount"', 'budget = { arg = "invoice"'),
    ],
)
def test_a_mistake_in_the_policy_is_an_error(old, new):
    assert old in TEXT
    with pytest.raises(ValueError):
        load_policy(TEXT.replace(old, new))
