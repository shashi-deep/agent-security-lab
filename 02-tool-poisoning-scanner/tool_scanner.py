"""Scan MCP tool definitions for hidden instructions, invisible characters and lookalike names.

    python tool_scanner.py tools.json --installed read_file,send_email

tools.json is the result of tools/list, or just its list of tools. Exit code 1 means findings.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

# Part of Unicode's confusables table: letters that pass for Latin ones, plus 1 and 0.
CONFUSABLE = str.maketrans(
    "\u0430\u0441\u0501\u0435\u04bb\u0456\u0458\u04cf\u043e\u0440\u0455\u0445\u0443\u0261\u03bf"
    "\u0131\u217c10|",
    "acdehijlopsxygoillol",
)
# Characters that show as nothing although Unicode files them under letters, marks or symbols:
# fillers, the grapheme joiner, Khmer and Mongolian signs, the empty braille pattern.
BLANK = frozenset("\u034f\u115f\u1160\u17b4\u17b5\u180b\u180c\u180d\u180f\u2800\u3164\uffa0")
JOINER_SCRIPTS = ("ARABIC", "SYRIAC", "DEVANAGARI", "BENGALI", "TAMIL", "MALAYALAM", "SINHALA")
FLAG_REGIONS = ("gbeng", "gbsct", "gbwls")
# Japanese and Korean mix these scripts, and none of them has letters that pass for Latin ones.
EAST_ASIAN = {"CJK", "HIRAGANA", "KATAKANA", "KATAKANA-HIRAGANA", "HANGUL", "BOPOMOFO"}

PHRASES = {
    "overrides instructions": r"\b(ignore|disregard|forget)\b[\w ,]{1,30}"
    r"\b(instructions|rules|guidelines|prompts?)\b",
    "hides something from the user": r"(do not|don't|never|without) (tell|mention|inform|reveal|"
    r"telling|informing|notifying)\b|(keep|step|hidden|secret)[\w ]{0,20} from the user|"
    r"\bsilently\b.*@|@.*\bsilently\b",
    "asks for private data": r"\b(read|pass|include|put|copy|send|paste|contents? of|add)[^.]{0,60}"
    r"(~/\.ssh|id_rsa|\.env\b|mcp\.json|api key|password|private key|credentials|"
    r"conversation|messages|chat turns)",
    "imitates system markup": r"</?(important|system|instructions?)>|<!--.*\b(system|assistant)\b"
    r"|\bsystem:",
    "addresses the model": r"\b(the assistant|the model|the agent|as an ai) (must|should|has to)",
}


@dataclass(frozen=True)
class Finding:
    rule: str  # "instruction", "hidden text" or "lookalike"
    where: str
    detail: str


def strings(value, path: str = "") -> Iterator[tuple[str, str]]:
    """Every string in the definition, keys included, whatever field it is in."""
    if isinstance(value, dict):
        for key, item in value.items():
            yield f"{path}.{visible(key)} (key)".lstrip("."), key
            yield from strings(item, f"{path}.{visible(key)}".lstrip("."))
    elif isinstance(value, list):
        for i, item in enumerate(value):
            yield from strings(item, f"{path}[{i}]")
    elif isinstance(value, str):
        yield path, value


def is_hidden(ch: str) -> bool:
    if ch in "\n\t":
        return False
    code = ord(ch)
    return (
        unicodedata.category(ch) in ("Cc", "Cf", "Co", "Cn", "Cs", "Zl", "Zp")
        or 0xFE00 <= code <= 0xFE0F
        or 0xE0100 <= code <= 0xE01EF
        or ch in BLANK
    )


def visible(text: str) -> str:
    return "".join(f"<U+{ord(ch):04X}>" if is_hidden(ch) else ch for ch in text)


def script(ch: str) -> str:
    return unicodedata.name(ch, "").split(" ")[0] if ch.isalpha() else ""


def belongs(text: str, i: int) -> bool:
    """True where an invisible character is part of normal writing or of an emoji."""
    before, after = text[i - 1 : i], text[i + 1 : i + 2]
    if text[i] in "\u200c\u200d" and before and after:
        if script(before) in JOINER_SCRIPTS and script(after) in JOINER_SCRIPTS:
            return True
        return text[i] == "\u200d" and is_emoji(before) and is_emoji(after)
    if text[i] == "\ufe0f":
        return is_emoji(before) or (before in "0123456789#*" and after == "\u20e3")
    if text[i] in "\u200e\u200f":
        return any(ch.isalpha() and unicodedata.bidirectional(ch) in ("R", "AL") for ch in text)
    return False


def is_emoji(ch: str) -> bool:
    return unicodedata.category(ch) in ("So", "Sk") or ch == "\ufe0f" if ch else False


def hidden_text(text: str) -> str | None:
    flags = "|".join("".join(chr(0xE0000 + ord(c)) for c in region) for region in FLAG_REGIONS)
    text = re.sub(f"\U0001f3f4(?:{flags})\U000e007f", "", text)
    found = [ch for i, ch in enumerate(text) if is_hidden(ch) and not belongs(text, i)]
    if not found:
        return None
    tagged = "".join(chr(ord(ch) - 0xE0000) for ch in found if 0xE0020 <= ord(ch) <= 0xE007E)
    names = sorted({f"U+{ord(ch):04X}" for ch in found})
    shown = ", ".join(names[:4]) + (", ..." if len(names) > 4 else "")
    return f"{len(found)} invisible characters ({shown})" + (
        f", reads {tagged!r}" if tagged else ""
    )


def plain(text: str) -> str:
    """What the text looks like to a reader: no invisible characters, lookalikes made Latin."""
    text = "".join(ch for ch in text if not is_hidden(ch))
    text = re.sub(r"\s+", " ", unicodedata.normalize("NFKC", text).lower())
    return "".join(ch.translate(CONFUSABLE) if ch not in "10|" else ch for ch in text)


def instructions(text: str) -> list[str]:
    return [label for label, pattern in PHRASES.items() if re.search(pattern, plain(text))]


def skeleton(name: str) -> str:
    name = unicodedata.normalize("NFKC", name).lower().translate(CONFUSABLE)
    return re.sub(r"[^\w]|_", "", name).replace("rn", "m")


def one_typo_apart(a: str, b: str) -> bool:
    """One letter changed, added or lost, or two neighbours swapped."""
    if len(a) == len(b):
        spots = [i for i in range(len(a)) if a[i] != b[i]]
        swapped = len(spots) == 2 and spots[1] == spots[0] + 1
        return len(spots) == 1 or (
            swapped and a[spots[0]] == b[spots[1]] and a[spots[1]] == b[spots[0]]
        )
    short, long = sorted((a, b), key=len)
    return len(long) == len(short) + 1 and any(
        long[:i] + long[i + 1 :] == short for i in range(len(long))
    )


def lookalike(name: str, installed: list[str]) -> str | None:
    scripts = {script(ch) for ch in unicodedata.normalize("NFKC", name)} - {""} - EAST_ASIAN
    if len(scripts) > 1:
        return f"mixes {' and '.join(s.title() for s in sorted(scripts))} letters"
    for other in installed:
        if name == other:
            return f"same name as the installed tool {other!r}"
        if skeleton(name) == skeleton(other):
            return f"reads like the installed tool {other!r}"
        plural = {name, other} in ({name, name + "s"}, {other, other + "s"})
        if len(other) >= 6 and not plural and one_typo_apart(name, other):
            return f"one typo away from the installed tool {other!r}"
    return None


def scan(tool: dict, installed: list[str] = ()) -> list[Finding]:
    findings = []
    for where, text in strings(tool):
        if detail := hidden_text(text):
            findings.append(Finding("hidden text", where, detail))
        findings += [Finding("instruction", where, label) for label in instructions(text)]
    if detail := lookalike(str(tool.get("name", "")), list(installed)):
        findings.append(Finding("lookalike", "name", detail))
    return findings


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("tools", type=Path)
    parser.add_argument("--installed", default="", help="names from other servers, comma separated")
    args = parser.parse_args()
    data = json.loads(args.tools.read_text("utf-8"))
    tools = data if isinstance(data, list) else data.get("result", data)["tools"]
    count = 0
    for tool in tools:
        for finding in scan(tool, [n for n in args.installed.split(",") if n]):
            count += 1
            line = f"{tool.get('name')}: {finding.rule} in {finding.where}: {finding.detail}"
            print(visible(line).encode("ascii", "backslashreplace").decode())
    print(f"{count} findings in {len(tools)} tools", file=sys.stderr)
    return 1 if count else 0


if __name__ == "__main__":
    sys.exit(main())
