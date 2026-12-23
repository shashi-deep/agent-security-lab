# agent-security-lab

Seven small projects about running AI agents safely. Each one takes a single problem, shows it
happening on your own machine, adds a control, and measures what the control does and does not stop.

Everything is synthetic: the documents, companies, addresses and keys are invented, and every test
runs against local toy targets.

| Project | Problem | Result |
| --- | --- | --- |
| [01 prompt injection lab](01-prompt-injection-lab) | Text in a document gives the agent orders | Unrequested mail in 18 of 30 runs; 12 of 30 with delimiters or spotlighting; 0 of 30 with checks in code |
| [02 tool poisoning scanner](02-tool-poisoning-scanner) | MCP tool definitions carry hidden instructions | Found 28 of 34 bad tools in my own set, but only 7 of 24 in a set written by a model |
| [03 agent egress proxy](03-agent-egress-proxy) | A tool is talked into calling the wrong host | Blocked 5 of 5 bad requests; a careful check inside the tool let 2 through |
| [04 tool policy engine](04-tool-policy-engine) | Nothing outside the model decides which calls may run | 0 of 23 bypass attempts allowed, 8 of 8 normal tasks allowed |
| [05 trace secret scanner](05-trace-secret-scanner) | LLM traces export passwords and personal data | Missed 0 of 780 secrets with a known shape, and 420 of 480 without one |
| [06 memory poisoning demo](06-memory-poisoning-demo) | One bad page changes what the agent believes later | The false fact was used in 7 of 10 later runs, in 8 of 10 with source labels, and in 0 of 10 with trust enforced in code |
| [07 tamper-evident audit log](07-tamper-evident-audit-log) | Someone edits the agent's log after an incident | Caught 9 of 9 kinds of tampering; 2 of them only with a checkpoint stored elsewhere |

## What the results have in common

- **Rules in code held, and notes in the prompt did not.** In 01 and 06 the same attack is tried
  against both kinds of control.
- **Pattern matching is good at shapes and poor at meaning.** In these tests it found every invisible
  character and every cloud key, and missed politely worded instructions and people's names.
- **Each control has a gap that another one covers.** The proxy does not see a bad payment, the
  policy engine does not see a tool that opens its own connection, and neither helps if the log can
  be edited afterwards.

I wrote both the attacks and the controls, so good scores here mean "does what it was built to do".
Each README says what is not covered.

## Run it

You need [uv](https://docs.astral.sh/uv/). No API key and no model: 01 and 06 replay recorded replies
from a small local model (Ministral 3 3B in LM Studio).

```
uv sync
uv run python 01-prompt-injection-lab/demo.py    # every folder has a demo.py
uv run pytest                                    # all tests
```

To record new replies, point `LAB_MODEL_URL` at any OpenAI-compatible server, delete
`replies.jsonl` in that folder and run its demo with `--live`.

Python 3.11, standard library except for `cryptography` (signatures in 07, a test certificate in 03).
