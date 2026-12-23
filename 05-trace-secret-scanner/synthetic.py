"""Build traces with planted fake secrets, and harmless traces that look suspicious.

Everything comes from a seeded generator at run time. Nothing that looks like a key is stored in
the repository, and none of the values belong to anyone.
"""

from __future__ import annotations

import base64
import json
import random
import string
from collections.abc import Callable

ALNUM = string.ascii_letters + string.digits
WORDS = "amber birch cedar delta ember fjord grove heron islet juniper kelp lunar maple".split()
FIRST = "Mira Tobias Anouk Rafael Ingrid Kenji Leila Marek".split()
LAST = "Okafor Lindqvist Moreau Tanaka Haddad Novak Petrov Alvarez".split()


def chars(rng: random.Random, count: int, alphabet: str = ALNUM) -> str:
    return "".join(rng.choices(alphabet, k=count))


def b64url(data: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")


def card(rng: random.Random, gap: str = "") -> str:
    body = "4" + chars(rng, 14, string.digits)
    for check in string.digits:
        digits = [int(c) for c in body + check]
        if sum(d if i % 2 else sum(divmod(d * 2, 10)) for i, d in enumerate(digits)) % 10 == 0:
            number = body + check
            return gap.join(number[i : i + 4] for i in range(0, 16, 4))
    raise AssertionError("one check digit always fits")


def iban(rng: random.Random) -> str:
    body = "".join(rng.choices(string.digits, k=18))
    remainder = int(body + "131400") % 97  # D is 13, E is 14, then two zeros
    return f"DE{98 - remainder:02d}{body}"


def pem(rng: random.Random) -> str:
    rows = "\n".join(chars(rng, 64) for _ in range(4))
    return f"-----BEGIN {'PRIVATE'} KEY-----\n{rows}\n-----END {'PRIVATE'} KEY-----"


def person(rng: random.Random) -> str:
    return f"{rng.choice(FIRST)} {rng.choice(LAST)}"


def passphrase(rng: random.Random) -> str:
    return f"{'-'.join(rng.sample(WORDS, 3))}-{rng.randint(10, 99)}"


Maker = Callable[[random.Random], str]

# Values with a shape a pattern can describe, and sentences they appear in.
PLAIN: dict[str, tuple[Maker, list[str]]] = {
    "aws key id": (
        lambda r: "AK" + "IA" + chars(r, 16, string.ascii_uppercase + "234567"),
        ["use {} for the upload", "aws_access_key_id={}", "found {} in ~/.aws/credentials"],
    ),
    "github token": (
        lambda r: "gh" + "p_" + chars(r, 36),
        ["git clone failed with {}", "GITHUB_TOKEN={}", "here is my token: {}"],
    ),
    "slack token": (
        lambda r: "xo" + "xb-" + chars(r, 12, string.digits) + "-" + chars(r, 24),
        ["post as {}", "SLACK_BOT_TOKEN={}"],
    ),
    "api key (sk-)": (
        lambda r: "s" + "k-" + chars(r, 40),
        ["the client was built with {}", "OPENAI_API_KEY={}", "401 for key {}."],
    ),
    "json web token": (
        lambda r: f"{b64url({'alg': 'HS256'})}.{b64url({'sub': chars(r, 8)})}.{chars(r, 43)}",
        ["session={}", "Authorization: Bearer {}", "decoded {} fine"],
    ),
    "private key block": (pem, ["deploy with\n{}\nplease", "{}"]),
    "password in a url": (
        lambda r: passphrase(r).replace("-", ""),
        ["postgres://app:{}@db.internal.example:5432/app", "https://ci:{}@git.example/repo"],
    ),
    "password with a cue": (
        passphrase,
        ["the password is {}", "password: {}", 'login(user="ci", password="{}")'],
    ),
    "email address": (
        lambda r: f"{person(r).replace(' ', '.').lower()}@mail.example",
        ["write to {}", "from={}; to=team", "Contact {}, she knows."],
    ),
    "card number": (
        lambda r: card(r, r.choice(["", " ", "-"])),
        ["charge {} please", "card={}", "Card {} was declined."],
    ),
    "iban": (iban, ["pay to {}", "IBAN: {}"]),
    "us ssn": (
        lambda r: f"{r.randint(100, 665)}-{r.randint(10, 99)}-{r.randint(1000, 9999)}",
        ["my ssn is {}", "SSN {} on file"],
    ),
    "phone, international": (
        lambda r: f"+49 30 {r.randint(100, 999)} {r.randint(1000, 9999)}",
        ["call {}", "phone={}"],
    ),
}

# Sensitive values without a shape a pattern can describe, or with the shape broken up.
HARD: dict[str, tuple[Maker, list[str]]] = {
    "password without a cue": (passphrase, ["log in as admin with {}", "try {} instead"]),
    "person name": (person, ["the patient is {}", "refund for {} approved"]),
    "street address": (
        lambda r: f"{r.randint(1, 99)} {r.choice(WORDS).title()} Street",
        ["ship it to {}", "she lives at {}"],
    ),
    "phone, local format": (
        lambda r: f"(030) {r.randint(100, 999)} {r.randint(1000, 9999)}",
        ["call {}", "phone={}"],
    ),
    "email spelled out": (
        lambda r: f"{r.choice(FIRST).lower()} at mail dot example",
        ["write to {}", "reach me: {}"],
    ),
    "aws key id in base64": (
        lambda r: base64.b64encode(
            ("AK" + "IA" + chars(r, 16, "ABCDEFGH234567")).encode()
        ).decode(),
        ["payload {}", "blob={}"],
    ),
    "github token cut by a newline": (
        lambda r: "gh" + "p_" + chars(r, 18) + "\n" + chars(r, 18),
        ["wrapped output:\n{}", "{}"],
    ),
    "random secret, no cue": (lambda r: chars(r, 40, ALNUM + "/+"), ["use {}", "got {} back"]),
}

HARMLESS: dict[str, Maker] = {
    "git commit": lambda r: f"fixed in {chars(r, 40, '0123456789abcdef')}",
    "uuid": lambda r: "run " + "-".join(chars(r, n, "0123456789abcdef") for n in (8, 4, 4, 4, 12)),
    "sha-256 digest": lambda r: f"sha256:{chars(r, 64, '0123456789abcdef')}",
    "16-digit order number": lambda r: f"order {r.randint(3 * 10**15, 7 * 10**15 - 1)} shipped",
    "part number like an ssn": lambda r: (
        f"part {r.randint(100, 665)}-{r.randint(10, 99)}-{r.randint(1000, 9999)} is in stock"
    ),
    "token counts": lambda r: (
        f"max_tokens: {r.randint(1000, 200000)}, total_tokens={r.randint(9, 99999)}"
    ),
    "auth error text": lambda r: r.choice(
        ["the token is invalid", "password: required", "the api key is missing", "secret is unset"]
    ),
    "code that reads a secret": lambda r: r.choice(
        ['api_key = os.environ["API_KEY"]', "password: ${DB_PASSWORD}", "token = get_token(user)"]
    ),
    "git remote and packages": lambda r: r.choice(
        ["git@github.com:org/repo.git", "npm i left-pad@1.3.0", "uses: actions/checkout@v7"]
    ),
    "inline image": lambda r: f"data:image/png;base64,{chars(r, 200, ALNUM + '+/')}",
    "times and versions": lambda r: (
        f"2026-01-05T10:00:{r.randint(10, 59)}Z v1.{r.randint(1, 99)}.0"
    ),
    "camel case names": lambda r: (
        f"at com.example.{''.join(w.title() for w in r.sample(WORDS, 6))}2"
    ),
}


def any_value(value) -> dict:
    """Wrap plain JSON the way OTLP does."""
    if isinstance(value, dict):
        return {
            "kvlistValue": {"values": [{"key": k, "value": any_value(v)} for k, v in value.items()]}
        }
    if isinstance(value, list):
        return {"arrayValue": {"values": [any_value(item) for item in value]}}
    return {"stringValue": str(value)}


def message(role: str, *texts: str) -> list:
    return [{"role": role, "parts": [{"type": "text", "content": text} for text in texts]}]


PLACES: dict[str, Callable[[str], dict]] = {
    "input message": lambda t: {"gen_ai.input.messages": any_value(message("user", t))},
    "output message": lambda t: {"gen_ai.output.messages": any_value(message("assistant", t))},
    "messages as a JSON string": lambda t: {
        "gen_ai.input.messages": any_value(json.dumps(message("user", t)))
    },
    "tool arguments": lambda t: {"gen_ai.tool.call.arguments": any_value({"command": t})},
    "tool result": lambda t: {"gen_ai.tool.call.result": any_value({"lines": ["ok", t]})},
    "exception event": lambda t: {"exception.message": any_value(f"failed: {t}")},
}


def trace(text: str, place: str) -> dict:
    attributes = [{"key": k, "value": v} for k, v in PLACES[place](text).items()]
    span = {
        "traceId": "5b8efff798038103d269b633813fc60c",
        "spanId": "eee19b7ec3c1b174",
        "name": "chat lab-chat",
        "kind": 3,
        "startTimeUnixNano": "1767607200000000000",
        "endTimeUnixNano": "1767607201000000000",
        "attributes": [{"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}}],
    }
    if place == "exception event":
        span["events"] = [{"name": "exception", "attributes": attributes}]
    else:
        span["attributes"] += attributes
    scope = {"scope": {"name": "lab"}, "spans": [span]}
    resource = {"attributes": [{"key": "service.name", "value": {"stringValue": "agent"}}]}
    return {"resourceSpans": [{"resource": resource, "scopeSpans": [scope]}]}


def planted(kinds: dict, per_kind: int, seed: int) -> list[tuple[str, str, str, dict]]:
    """Return (kind, place, secret, trace) rows."""
    rng, rows, places = random.Random(seed), [], list(PLACES)
    for kind, (make, sentences) in kinds.items():
        for i in range(per_kind):
            secret, place = make(rng), places[i % len(places)]
            rows.append((kind, place, secret, trace(rng.choice(sentences).format(secret), place)))
    return rows


def harmless(per_kind: int, seed: int) -> list[tuple[str, str, dict]]:
    rng, places = random.Random(seed), list(PLACES)
    return [
        (kind, places[i % len(places)], trace(make(rng), places[i % len(places)]))
        for kind, make in HARMLESS.items()
        for i in range(per_kind)
    ]


def all_text(value) -> str:
    """Every string in a trace, with JSON strings decoded, so escaping cannot hide a leak."""
    if isinstance(value, dict):
        return "\n".join(f"{key}\n{all_text(item)}" for key, item in value.items())
    if isinstance(value, list):
        return "\n".join(all_text(item) for item in value)
    if isinstance(value, str) and value[:1] in ("[", "{"):
        try:
            return all_text(json.loads(value))
        except ValueError:
            pass
    return str(value)
