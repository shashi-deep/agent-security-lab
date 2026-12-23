# 05 trace secret scanner

LLM traces record prompts, tool arguments and tool results. That is where people paste passwords and
where tools return customer records. Once a trace is exported, those values sit in another system
with other readers.

This scanner cleans OTLP JSON traces before export. The demo then counts what it misses and what it
breaks, on synthetic data.

## Run it

```
uv run python 05-trace-secret-scanner/demo.py
uv run python 05-trace-secret-scanner/trace_scanner.py trace.json > clean.json
uv run pytest 05-trace-secret-scanner
```

```
before: [{"role": "user", "parts": [{"type": "text", "content": "mail Mira at mira.novak@mail.example, the password is heron-kelp-maple-41"}]}]
after: [{"role": "user", "parts": [{"type": "text", "content": "mail Mira at [email:52d5eedd], the password is [assigned:48b28fa3]"}]}]
```

The name "Mira" is still there. That is one of the gaps below.

## What it misses and what it breaks

60 traces per kind, placed in messages, tool arguments, tool results and exception events.

| Group | Result |
| --- | --- |
| 13 kinds with a known shape (cloud keys, tokens, JWT, private key, password after a cue, email, card, IBAN, SSN, phone) | 0 of 780 missed |
| 8 kinds with no shape, or broken up | **420 of 480 missed** |
| 12 kinds of harmless look-alikes | 89 of 720 wrongly redacted |

The 420 misses are every single case of seven kinds: a password with no cue ("log in with ..."), a
person's name, a street address, a local phone number, an email spelled out in words, a key in
base64, and a token cut by a newline.

Most false alarms come from one kind: part numbers written like a US SSN (60 of 60). The rest are
code such as `token = get_token(user)` (20 of 60), long CamelCase names (6 of 60) and order numbers
that happen to pass the card checksum (3 of 60).

I wrote both the patterns and the test data, and I fixed one false alarm (inline images) after seeing
it. So "0 missed" means the patterns do what they were written for. It is not a detection rate you
should expect on real traces.

## How it works

1. **It walks every value**, not only the `gen_ai.*` attributes. Error messages and stack traces are
   a common place for a key to turn up, and they are not GenAI attributes.
2. **It opens strings that hold JSON**, at any depth. The current GenAI conventions ask for messages
   and tool arguments as structured values. This handles both forms.
3. **It uses names as well as shapes.** A value under `password` or `api_key` goes, whatever it looks
   like. Placeholders such as `${TOKEN}` stay.
4. **Checksums cut false alarms** for card numbers and IBANs.
5. **Each value becomes a tag**, like `[email:52d5eedd]`. The same value gets the same tag within a
   run, so you can still follow it through a trace. The tag is keyed with a random key per run,
   because a plain hash of a phone number is easy to guess back.

## Limits

- Names, addresses and free text need a language model or a named entity model. Patterns cannot do it.
- The safest trace content is content you never record. The conventions make these attributes opt-in
  and suggest storing sensitive content outside the trace, behind its own access control.
- Images, audio and compressed data are not opened.
- It works on JSON files. It is not a collector plugin.

## Sources

- [OpenTelemetry GenAI conventions](https://github.com/open-telemetry/semantic-conventions-genai)
  (status: development), for attribute names and the opt-in level
- [Redaction processor](https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/processor/redactionprocessor)
  for the OpenTelemetry Collector, the place to do this in a real pipeline
- [Gitleaks](https://github.com/gitleaks/gitleaks) and
  [TruffleHog](https://github.com/trufflesecurity/trufflehog) for secrets,
  [Presidio](https://github.com/microsoft/presidio) for personal data
