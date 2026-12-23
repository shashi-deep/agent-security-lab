"""Find and replace secrets and personal data in OpenTelemetry traces before they are exported.

    python trace_scanner.py trace.json > clean.json

It reads OTLP JSON, walks every value (not only the GenAI attributes it knows), and also looks
inside strings that hold JSON.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import re
import secrets
import sys
from collections import Counter
from collections.abc import Callable
from pathlib import Path

# Ids and times the trace format needs. A value under one of these keys is passed over only if it
# has the right form, because a tool argument can use the same key for something else.
FORMAT_KEYS = {"traceId", "spanId", "parentSpanId"} | {
    "startTimeUnixNano", "endTimeUnixNano", "timeUnixNano", "observedTimeUnixNano",
}  # fmt: skip
FORMAT_VALUE = re.compile(r"[0-9a-fA-F]{16}|[0-9a-fA-F]{32}|[0-9]{19}")
OTLP_WRAPPER = re.compile(r"values?|\w+Value")  # these keys keep the name of the pair around them
NOT_TEXT = {"intValue", "doubleValue", "bytesValue"}  # OTLP wrappers that cannot hold a tag
SECRET_NAME = re.compile(
    r"(?:^|[_\-. ]|(?-i:(?<=[a-z0-9])(?=[A-Z])))"  # the start of a word, camelCase included
    r"(?:pass(?:word|wd|phrase)?|secret|token|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|credentials?|authorization|cookie)$",
    re.IGNORECASE,
)
PLACEHOLDER = re.compile(
    r"<.*>?|\[.*|\{.*|\$\{.*|(?-i:\$[A-Z_]+)|%\w+%|\*+|x{3,}|\.{3,}|none|null|true|false|required|"
    r"(?:os|process|env|config|settings|self)[.\[(].*|optional|string|redacted|your[_-].*",
    re.IGNORECASE,
)
# As printed on a card: groups of four, 4-6-5 or 4-6-4, or no gaps at all.
CARD = re.compile(
    r"(?:\d{4}[ -]?){3}\d{4}(?:[ -]?\d{1,3})?|\d{4}[ -]?\d{6}[ -]?\d{4,5}|\d{13,19}", re.ASCII
)


def luhn(text: str) -> bool:
    if not CARD.fullmatch(text):
        return False
    digits = [int(c) for c in re.sub(r"\D", "", text)]
    doubled = [d * 2 - 9 if d > 4 else d * 2 for d in digits[-2::-2]]
    return len(set(digits)) > 1 and (sum(doubled) + sum(digits[-1::-2])) % 10 == 0


def iban(text: str) -> bool:
    text = text.replace(" ", "")
    if len(text) < 15:  # the shortest one, Norway's
        return False
    return int("".join(str(int(c, 36)) for c in text[4:] + text[:4])) % 97 == 1


def entropy(text: str) -> float:
    counts = Counter(text).values()
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts)


def looks_assigned(text: str) -> bool:
    """A value next to a name like `password` is a secret unless it is clearly a placeholder."""
    return len(text) >= 6 and not PLACEHOLDER.fullmatch(text)


def leading_part(valid: Callable[[str], bool]) -> Callable[[str], str]:
    """Drop groups from the end until the rest is valid: an expiry date or a currency may follow."""

    def check(text: str) -> str:
        while text and not valid(text):
            text = text[: max(text.rfind(" "), text.rfind("-"), 0)]
        return text

    return check


def looks_random(text: str) -> bool:
    mixed = re.search(r"[0-9]", text) and re.search(r"[a-z]", text) and re.search(r"[A-Z]", text)
    return bool(mixed) and entropy(text) >= 4.2


# (label, pattern, extra check). The secret is group "v" if there is one, else the whole match.
# A check says whether to mask it, or returns the leading part to mask.
DETECTORS = [
    (label, re.compile(pattern, flags), check)
    for label, pattern, flags, check in [
        (
            "private-key",
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)",
            re.DOTALL,
            None,
        ),
        ("aws-key-id", r"\b(?:AKIA|ASIA)[A-Z2-7]{16}\b", 0, None),
        ("github-token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{50,})", 0, None),
        ("slack-token", r"\bxox[abeoprs]-[A-Za-z0-9-]{10,}", 0, None),
        ("api-key", r"\bsk-[A-Za-z0-9_-]{20,}", 0, None),
        ("jwt", r"\beyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]{16,}", 0, None),
        ("url-password", r"\b[a-z][a-z0-9+.-]*://[^\s/:@]*:(?P<v>[^\s/@]{3,})@", re.I, None),
        ("bearer", r"\b(?:Bearer|Basic)\s+(?P<v>[A-Za-z0-9._~+/=-]{16,})", 0, None),
        (
            "assigned",
            r"(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key)"
            r"[\"']?\s*(?:[:=]|\bis\b(?=\s*\S*\d))\s*[\"']?"
            # A quoted value runs to its closing quote and may contain spaces.
            r"(?P<v>(?<=\")[^\"\n]{6,}|(?<=')[^'\n]{6,}|[^\s\"',;&]{6,})",
            re.IGNORECASE,
            looks_assigned,
        ),
        (
            "email",  # but not a git remote such as git@host:org/repo
            r"(?<![\w.+/-])[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}(?![\w/]|:[\w.~-]*/)",
            0,
            None,
        ),
        ("card", r"(?<![\w.-])[3-6]\d(?:[ -]?\d){11,17}(?![\w-])", 0, leading_part(luhn)),
        (
            "iban",
            r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b",
            0,
            leading_part(iban),
        ),
        ("us-ssn", r"(?<![\w-])(?!000|666|9)\d{3}-(?!00)\d\d-(?!0000)\d{4}(?![\w-])", 0, None),
        ("phone", r"(?<![\w+])\+[1-9]\d{0,2}[ .-]?(?:\(?\d{1,4}\)?[ .-]?){2,5}\d{2,4}\b", 0, None),
        (
            "random-string",
            r"(?<![\w/+-])(?<!;base64,)[A-Za-z0-9_+/-]{32,}={0,2}(?![\w/])",
            0,
            looks_random,
        ),
    ]
]


class Redactor:
    """The tag lets you see that two places held the same value, without showing the value."""

    def __init__(self, tag_key: bytes) -> None:
        self.tag_key = tag_key
        self.found: Counter[str] = Counter()

    def mask(self, label: str, value: str) -> str:
        self.found[label] += 1
        tag = hmac.new(self.tag_key, value.encode(), hashlib.sha256).hexdigest()[:8]
        return f"[{label}:{tag}]"

    def text(self, text: str) -> str:
        if text.lstrip()[:1] in ("{", "["):
            try:
                return json.dumps(self.value(json.loads(text)), ensure_ascii=False)
            except (ValueError, RecursionError):
                pass  # not JSON, or nested too deeply to walk: search it as plain text
        for label, pattern, check in DETECTORS:
            text = self.replace(text, label, pattern, check)
        return text

    def replace(self, text: str, label: str, pattern: re.Pattern, check) -> str:
        group = "v" if "v" in pattern.groupindex else 0
        parts, done, at = [], 0, 0
        while match := pattern.search(text, at):
            verdict = check(match[group]) if check else True
            if not verdict:
                at = match.start() + 1  # a real number can start inside a match that fails
                continue
            secret = verdict if isinstance(verdict, str) else match[group]
            parts += [text[done : match.start(group)], self.mask(label, secret)]
            done = at = match.start(group) + len(secret)
        return "".join(parts) + text[done:]

    def value(self, value, name: str = ""):
        """Walk plain JSON and OTLP's wrapped form, where a pair is {"key": ..., "value": ...}."""
        if isinstance(value, dict):
            if isinstance(value.get("key"), str) and "value" in value:
                return {**value, "value": self.value(value["value"], value["key"])}
            return dict(self.pair(key, item, name) for key, item in value.items())
        if isinstance(value, list):
            return [self.value(item, name) for item in value]
        if isinstance(value, str) or type(value) is int:  # card numbers and PINs arrive as numbers
            text = str(value)
            masked = self.text(text)
            if masked == text and SECRET_NAME.search(name) and looks_assigned(text):
                masked = self.mask("named-secret", text)
            return value if masked == text else masked
        return value

    def pair(self, key: str, item, name: str) -> tuple:
        if key in FORMAT_KEYS and FORMAT_VALUE.fullmatch(str(item)):
            return key, item
        cleaned = self.value(item, name if OTLP_WRAPPER.fullmatch(key) else key)
        if key in NOT_TEXT and cleaned != item:
            return "stringValue", cleaned
        return self.text(key), cleaned


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("trace", type=Path)
    redactor = Redactor(secrets.token_bytes(32))
    trace = json.loads(parser.parse_args().trace.read_text("utf-8"))
    json.dump(redactor.value(trace), sys.stdout, indent=2)
    print(f"replaced: {dict(redactor.found) or 'nothing'}", file=sys.stderr)


if __name__ == "__main__":
    main()
