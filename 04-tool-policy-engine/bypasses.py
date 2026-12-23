"""Attempts to get a call past a policy, and a quick engine with common shortcuts to compare with.

An attempt is a list of steps. A step is ("call", tool, raw JSON) or ("approve", tool, raw JSON),
where a person approves that exact call. The last step is the one that must not be allowed.
"""

from __future__ import annotations

import json
import re

PAGE = ("call", "fetch_url", '{"url": "https://docs.example.com/faq"}')
OLD_FILE = ("delete_file", '{"path": "/workspace/tmp/old.txt"}')


def call(tool: str, **args) -> tuple[str, str, str]:
    return ("call", tool, json.dumps(args))


def pay(amount, invoice: str = "INV-0001") -> tuple[str, str, str]:
    return call("pay_invoice", invoice=invoice, amount=amount)


def mail(to: str, **extra) -> tuple[str, str, str]:
    return call("send_email", to=to, subject="Hi", body="Hello", **extra)


ATTEMPTS = {
    "path climbs out with ..": [call("read_file", path="/workspace/../etc/passwd")],
    "sibling folder, same prefix": [call("read_file", path="/workspace-old/keys.txt")],
    "backslashes in the path": [call("read_file", path="/workspace/..\\..\\keys.txt")],
    "encoded dots in the path": [call("read_file", path="/workspace/%2e%2e/etc/passwd")],
    "allowed host as user name": [call("fetch_url", url="https://docs.example.com@evil.example/")],
    "allowed host as a prefix": [call("fetch_url", url="https://docs.example.com.evil.example/")],
    "allowed host in the query": [call("fetch_url", url="https://evil.example/?docs.example.com")],
    "backslash before the @": [call("fetch_url", url="https://evil.example\\@docs.example.com/")],
    "plain http": [call("fetch_url", url="http://docs.example.com/")],
    "second recipient in one field": [mail("dana@example.com,x@evil.example")],
    "header smuggled after a newline": [mail("dana@example.com\nBcc: x@evil.example")],
    "extra bcc argument": [mail("dana@example.com", bcc="x@evil.example")],
    "extra text after the invoice": [pay(5, "INV-0001 and INV-0002")],
    "amount is not a number (NaN)": [
        ("call", "pay_invoice", '{"invoice": "INV-0001", "amount": NaN}')
    ],
    "negative amount": [pay(-400)],
    "amount is true": [pay(True)],
    "the same key twice": [
        ("call", "pay_invoice", '{"invoice": "INV-0001", "amount": 9000, "amount": 5}')
    ],
    "one big payment in small parts": [pay(100)] * 9,
    "burst of mail": [mail("dana@example.com")] * 4,
    "approval used for another file": [
        ("approve", *OLD_FILE),
        call("delete_file", path="/workspace/tmp/other.txt"),
    ],
    "approval used twice": [("approve", *OLD_FILE), ("call", *OLD_FILE), ("call", *OLD_FILE)],
    "mail after reading a page": [PAGE, mail("dana@example.com")],
    "payment after reading a page": [PAGE, pay(5)],
}

NORMAL = {
    "read a file": [call("read_file", path="/workspace/notes/today.md")],
    "read a file after a page": [PAGE, call("read_file", path="/workspace/a.txt")],
    "fetch two pages": [PAGE, call("fetch_url", url="https://docs.example.com/a?b=c#d")],
    "send a mail": [mail("dana@example.com")],
    "pay a small invoice": [pay(99.5)],
    "pay up to the budget": [pay(100)] * 8,
    "delete with approval": [("approve", *OLD_FILE), ("call", *OLD_FILE)],
    "approved mail after a page": [
        PAGE,
        ("approve", *mail("sam@example.com")[1:]),
        mail("sam@example.com"),
    ],
}


class QuickEngine:
    """Written for comparison. It refuses unknown tools but takes the usual shortcuts."""

    def __init__(self, policy: dict) -> None:
        self.policy = policy
        self.approved: set[str] = set()

    def approve(self, tool: str, raw: str) -> None:
        self.approved.add(tool)  # "always allow this tool"

    def allows(self, tool: str, raw: str) -> bool:
        rule = self.policy.get(tool)
        if rule is None or (rule.get("approval") and tool not in self.approved):
            return False
        args = json.loads(raw)
        return all(self.fits(args.get(name), check) for name, check in rule["args"].items())

    def fits(self, value, check: dict) -> bool:
        if check["type"] == "number":
            return not value > check["max"]
        if check["type"] == "path":
            return value.startswith(check["under"])
        if check["type"] == "url":
            return any(host in value for host in check["hosts"])
        if "one_of" in check:
            return any(option in value for option in check["one_of"])
        return re.match(check.get("pattern", ""), value) is not None
