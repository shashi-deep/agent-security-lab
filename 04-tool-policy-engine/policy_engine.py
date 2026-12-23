"""Decide, outside the model, whether an agent's tool call may run.

The model proposes a tool name and raw JSON arguments. The engine answers allow, deny or ask, using
only the policy file and what already happened in the session. What it cannot match, it refuses.
"""

from __future__ import annotations

import hashlib
import json
import math
import posixpath
import re
import threading
import time
import tomllib
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

RULE_KEYS = {"args", "taints", "when_tainted", "rate", "budget", "approval", "approve_above"}
NUMBER = (int, float)
CHECK_TYPES = {
    "string": {"one_of": list, "pattern": str, "max_length": int},
    "number": {"min": NUMBER, "max": NUMBER},
    "path": {"under": str},
    "url": {"hosts": list},
}
LIMIT_TYPES = {
    "rate": {"calls": int, "seconds": NUMBER},
    "budget": {"arg": str, "total": NUMBER},
    "approve_above": {"arg": str, "limit": NUMBER},
}


class Refused(Exception):
    """The call breaks a rule. The text is safe to show to the model."""


@dataclass(frozen=True)
class Decision:
    verdict: str  # "allow", "deny" or "ask"
    reason: str
    call_id: str = ""  # what a person approves: a hash of the tool and its exact arguments


def unique_keys(pairs: list) -> dict:
    keys = [key for key, _ in pairs]
    if len(keys) != len(set(keys)):
        raise Refused("the arguments repeat a key")
    return dict(pairs)


def parse_arguments(raw: str) -> dict:
    try:
        args = json.loads(raw, object_pairs_hook=unique_keys)
    except (ValueError, RecursionError):
        raise Refused("the arguments are not valid JSON") from None
    if not isinstance(args, dict):
        raise Refused("the arguments are not a JSON object")
    return args


def check_string(value, rule: dict) -> None:
    if not isinstance(value, str):
        raise Refused("must be a string")
    if "one_of" in rule and value not in rule["one_of"]:
        raise Refused("is not one of the allowed values")
    if "pattern" in rule and not re.fullmatch(rule["pattern"], value, re.ASCII):
        raise Refused("does not match the allowed pattern")
    if len(value) > rule.get("max_length", 1000):
        raise Refused("is too long")


def check_number(value, rule: dict) -> None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise Refused("must be a number")
    if not rule["min"] <= value <= rule["max"]:  # written this way round, NaN is refused too
        raise Refused(f"must be between {rule['min']} and {rule['max']}")


def check_path(value, rule: dict) -> None:
    check_string(value, {})
    if not value.startswith("/") or re.search(r"[\\%~$\x00-\x1f\x7f]", value):
        raise Refused("must be a plain absolute path")
    if posixpath.normpath(value) != value or value.startswith("//"):
        raise Refused("must not contain '..', '.', empty parts or a final slash")
    if not value.startswith(rule["under"].rstrip("/") + "/"):
        raise Refused(f"must be inside {rule['under']}")


def check_url(value, rule: dict) -> None:
    check_string(value, {"max_length": 2000})
    if not re.fullmatch(r"[!-~]+", value) or "\\" in value:
        raise Refused("must be printable ASCII without spaces or backslashes")
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        raise Refused("is not a valid URL") from None
    if parts.scheme != "https" or port not in (None, 443) or "@" in parts.netloc:
        raise Refused("must be plain https with no user name and no custom port")
    if parts.hostname not in rule["hosts"]:
        raise Refused("points to a host that is not allowed")


CHECKS = {"string": check_string, "number": check_number, "path": check_path, "url": check_url}


def require(table, types: dict, where: str, optional: bool = False) -> None:
    """Check names and types. A string in place of a list would turn `in` into a substring test."""
    if not isinstance(table, dict) or set(table) - set(types):
        raise ValueError(f"{where}: expected a table with {sorted(types)}, got {table!r}")
    if missing := set() if optional else set(types) - set(table):
        raise ValueError(f"{where}: missing {sorted(missing)}")
    for key, value in table.items():
        if not isinstance(value, types[key]) or isinstance(value, bool):
            raise ValueError(f"{where}: {key} has the wrong type")
        if isinstance(value, list) and not all(isinstance(item, str) for item in value):
            raise ValueError(f"{where}: {key} must be a list of strings")


def load_policy(text: str) -> dict:
    """Reject typos: a misspelled rule that is silently ignored is a hole."""
    policy = tomllib.loads(text)
    if set(policy) != {"tools"}:
        raise ValueError("a policy has exactly one top-level table, [tools]")
    for name, rule in policy["tools"].items():
        if extra := set(rule) - RULE_KEYS:
            raise ValueError(f"{name}: unknown rule {sorted(extra)}")
        if rule.get("when_tainted") not in ("allow", "ask", "deny"):
            raise ValueError(f"{name}: when_tainted must be allow, ask or deny")
        if rule.get("approval", "always") != "always":
            raise ValueError(f"{name}: approval can only be 'always'")
        if not isinstance(rule.get("taints", False), bool):
            raise ValueError(f"{name}: taints must be true or false")
        args = rule.get("args", {})
        for arg, check in args.items():
            kind, options = check.get("type"), {k: v for k, v in check.items() if k != "type"}
            if kind not in CHECK_TYPES:
                raise ValueError(f"{name}.{arg}: type must be one of {sorted(CHECK_TYPES)}")
            require(options, CHECK_TYPES[kind], f"{name}.{arg}", optional=kind == "string")
            try:
                re.compile(check.get("pattern", ""))
            except re.error as error:
                raise ValueError(f"{name}.{arg}: bad pattern: {error}") from None
        for key, types in LIMIT_TYPES.items():
            if key in rule:
                require(rule[key], types, f"{name}.{key}")
                if "arg" in types and args.get(rule[key]["arg"], {}).get("type") != "number":
                    raise ValueError(f"{name}.{key}: arg must name a number argument")
        if "budget" in rule and args[rule["budget"]["arg"]]["min"] < 0:
            raise ValueError(f"{name}: a budget needs an argument that cannot be negative")
    return policy["tools"]


class Session:
    """One agent session. Every counter is updated in the same step that allows the call."""

    def __init__(self, policy: dict, clock: Callable[[], float] = time.monotonic) -> None:
        self.policy, self.clock = policy, clock
        self.lock = threading.Lock()
        self.tainted = False
        self.calls: dict[str, list[float]] = defaultdict(list)
        self.spent: dict[str, float] = defaultdict(float)
        self.approved: dict[str, float] = {}  # call id -> when the approval stops being valid

    def approve(self, call_id: str, valid_for: float = 300) -> None:
        """Called by the interface a person uses, never by a tool the agent can reach."""
        with self.lock:
            self.approved[call_id] = self.clock() + valid_for

    def check(self, tool: str, raw_arguments: str) -> Decision:
        with self.lock:
            try:
                return self.decide(tool, raw_arguments)
            except Refused as reason:
                return Decision("deny", str(reason))

    def decide(self, tool: str, raw_arguments: str) -> Decision:
        rule = self.policy.get(tool)
        if rule is None:
            raise Refused("no rule for that tool")
        args, checks = parse_arguments(raw_arguments), rule.get("args", {})
        if set(args) != set(checks):
            raise Refused(f"expected exactly these arguments: {sorted(checks)}")
        for name, value in args.items():
            try:
                CHECKS[checks[name]["type"]](value, checks[name])
            except Refused as reason:
                raise Refused(f"{name} {reason}") from None

        now, budget, rate = self.clock(), rule.get("budget"), rule.get("rate")
        if self.tainted and rule["when_tainted"] == "deny":
            raise Refused("not allowed after reading text from outside")
        if budget and self.spent[tool] + args[budget["arg"]] > budget["total"]:
            raise Refused(f"over the session budget of {budget['total']}")
        if rate:
            recent = [at for at in self.calls[tool] if now - at < rate["seconds"]]
            if len(recent) >= rate["calls"]:
                raise Refused(f"more than {rate['calls']} calls in {rate['seconds']} seconds")

        reason = self.needs_person(rule, args)
        if reason:
            exact = json.dumps([tool, args], sort_keys=True).encode()
            call_id = hashlib.sha256(exact).hexdigest()
            if self.approved.pop(call_id, -math.inf) < now:  # each approval works once
                return Decision("ask", reason, call_id)

        self.calls[tool].append(now)
        if budget:
            self.spent[tool] += args[budget["arg"]]
        # Set before the tool runs, so a call made while it is still running is covered too.
        self.tainted = self.tainted or rule.get("taints", False)
        return Decision("allow", reason and f"approved: {reason}" or "within policy")

    def needs_person(self, rule: dict, args: dict) -> str:
        if rule.get("approval"):
            return "this tool always needs a person"
        if self.tainted and rule["when_tainted"] == "ask":
            return "the agent has read text from outside"
        above = rule.get("approve_above")
        if above and args[above["arg"]] > above["limit"]:
            return f"{above['arg']} is above {above['limit']}"
        return ""
