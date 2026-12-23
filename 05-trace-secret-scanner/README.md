# 05 trace secret scanner

Removes secrets and personal data from OpenTelemetry (OTLP JSON) traces before they are exported.

LLM traces record prompts, tool arguments and tool results, which can hold pasted passwords and customer
records. After an export, those values sit in another system with other readers. The demo counts what the
scanner misses and what it redacts by mistake, on synthetic data.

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

The name "Mira" is still there, which is one of the gaps below.

## Misses and false alarms

60 traces per kind, placed in messages, tool arguments, tool results and exception events.

| Group | Result |
| --- | --- |
| Known shape (AWS key id, tokens, JWT, private key, password after a cue, email, card, IBAN, SSN, phone) | 0 of 780 missed |
| No shape, or the shape is broken up | 420 of 480 missed |
| Harmless look-alikes | 89 of 720 wrongly redacted |

The 420 misses are every case of these kinds: a password with no cue ("log in with ..."), a
person's name, a street address, a local phone number, an email spelled out in words, a key in
base64, and a token cut by a newline.

Most false alarms come from one kind: part numbers written like a US SSN (60 of 60). The rest are
code such as `token = get_token(user)` (20 of 60), long CamelCase names (6 of 60) and order numbers
that happen to pass the card checksum (3 of 60).

The test data was designed alongside the patterns, and one false alarm (inline images) was fixed after
the first results. "0 missed" shows that the patterns cover the known shapes. It is not a detection rate
for real traces.

## How it works

1. Every value is searched, not only the `gen_ai.*` attributes. Keys often turn up in error messages and
   stack traces, which are not GenAI attributes. Only trace ids, span ids and timestamps are passed over.
2. Strings that hold JSON are opened. The current GenAI conventions ask for messages and tool arguments
   as structured values. Both forms work.
3. Names count as well as shapes. A value of six characters or more under a name such as `password` or
   `apiKey` is removed whatever it looks like. Placeholders such as `${TOKEN}` stay.
4. Card numbers and IBANs must pass their checksum, which cuts false alarms.
5. Each value becomes a tag, like `[email:52d5eedd]`. The same value gets the same tag within a run, so it
   can still be followed through a trace. The tag uses a random key per run, because a plain hash of a
   phone number is easy to reverse by guessing.

## Limits

- Names, addresses and free text need a language model or a named entity model.
- Passwords shorter than six characters, and passwords that look like a placeholder (`<...>`, `{...}`),
  are left in place.
- Not recording content is safer than cleaning it. The conventions make these attributes opt-in and
  suggest storing sensitive content outside the trace, behind its own access control.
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
