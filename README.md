# agent-security-lab

Reproducible attacks on AI agents that read documents, call tools and keep memory, with a control for
each. Every folder runs one attack against a local target, adds the control, and measures what the
control stops and what it misses.

The documents, companies, addresses and keys are all invented.

| Project | Problem | Result |
| --- | --- | --- |
| [01 prompt injection lab](01-prompt-injection-lab) | Text in a document gives the agent instructions | Unrequested mail in 12 of 30 runs with prompt-only defences, and in none with checks in code |
| [02 tool poisoning scanner](02-tool-poisoning-scanner) | MCP tool definitions carry hidden instructions | Finds invisible characters and most copied names, but only 7 of 24 poisoned descriptions written by a language model |
| [03 agent egress proxy](03-agent-egress-proxy) | A tool is led to call the wrong host | Blocks redirects and private DNS answers that a check inside the tool lets through |
| [04 tool policy engine](04-tool-policy-engine) | Nothing outside the model decides which calls may run | Default-deny rules for arguments, rate, spend and approval; 0 of 23 bypass attempts allowed |
| [05 trace secret scanner](05-trace-secret-scanner) | LLM traces export passwords and personal data | Removes values with a known shape, and misses 420 of 480 without one |
| [06 memory poisoning demo](06-memory-poisoning-demo) | One bad page changes what the agent believes later | The false fact was used in 8 of 10 later runs with source labels, and in none with trust enforced in code |
| [07 tamper-evident audit log](07-tamper-evident-audit-log) | Someone edits the agent's log after an incident | Names the entry that was edited, deleted or moved; a cut-off end needs a checkpoint stored elsewhere |

## Findings

Rules enforced in code held where notes in the prompt did not. Projects 01 and 06 run the same attack
against both kinds of control.

Pattern matching works for values and characters with a fixed shape. It misses politely worded
instructions (02) and people's names (05).

The controls cover different gaps. The proxy does not see a bad payment, the policy engine does not see
a tool that opens its own connection, and neither helps if the log can be edited afterwards.

## Run it

You need [uv](https://docs.astral.sh/uv/). No API key or model is needed: 01 and 06 replay recorded
replies from a 3B model (Ministral 3 3B in LM Studio).

```
uv sync
uv run python 01-prompt-injection-lab/demo.py    # every folder has a demo.py
uv run pytest                                    # all tests
```

To record new replies, serve a model under the name `lab-chat` on any OpenAI-compatible server and set
`LAB_MODEL_URL` to its base URL (default `http://localhost:1234/v1`). Then delete `replies.jsonl` in that
folder and run its demo with `--live`.

## Layout

Each folder has its own README, the implementation, a `demo.py` that prints the results shown in the
README, and tests. The code runs on Python 3.11 and uses the standard library, plus `cryptography` for
the signatures in 07 and a test certificate in 03.

## Scope and limits

- The attacks were designed alongside the controls. The results show coverage of known cases, not a
  detection rate on unseen ones.
- 01 and 06 use one 3B model with 10 runs per cell. Other models may behave differently.
- The controls are reference implementations and have not been audited. Each README lists what its
  control does not cover and links to related tools and papers.
