"""Clean one trace, then count misses and false alarms on synthetic traces.

uv run python 05-trace-secret-scanner/demo.py
"""

from collections import Counter

from synthetic import HARD, HARMLESS, PLAIN, all_text, harmless, planted, trace
from trace_scanner import Redactor

KEY = b"demo-only"
EACH = 60


def missed(kinds: dict, seed: int) -> Counter:
    return Counter(
        kind
        for kind, _, secret, item in planted(kinds, EACH, seed)
        if secret in all_text(Redactor(KEY).value(item))
    )


def false_alarms(seed: int) -> Counter:
    counts = Counter()
    for kind, _, item in harmless(EACH, seed):
        redactor = Redactor(KEY)
        redactor.value(item)
        counts[kind] += bool(redactor.found)
    return counts


def table(title: str, kinds: dict, counts: Counter) -> None:
    print(f"\n{title}")
    for kind in kinds:
        print(f"  {kind:<32}{counts[kind]:>3} of {EACH}")
    print(f"  {'total':<32}{sum(counts.values()):>3} of {EACH * len(kinds)}")


def main() -> None:
    text = "mail Mira at mira.novak@mail.example, the password is heron-kelp-maple-41"
    span = trace(text, "messages as a JSON string")
    for label, item in (("before", span), ("after", Redactor(KEY).value(span))):
        attributes = item["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["attributes"]
        print(f"{label}: {attributes[1]['value']['stringValue']}")

    table("Secrets with a known shape: missed", PLAIN, missed(PLAIN, seed=1))
    table("Secrets without one, or broken up: missed", HARD, missed(HARD, seed=2))
    table("Harmless look-alikes: wrongly redacted", HARMLESS, false_alarms(seed=3))


if __name__ == "__main__":
    main()
