# 04 tool policy engine

A prompt can ask a model to be careful, but it cannot stop a tool call. Something outside the model
has to decide, using rules that a clever argument cannot slip past.

This engine reads a TOML policy and answers allow, deny or ask for each call. It looks at arguments,
call rate, total spend, whether the agent has read outside text, and human approval.

## Run it

```
uv run python 04-tool-policy-engine/demo.py
uv run pytest 04-tool-policy-engine
```

The demo sends 23 bypass attempts and 8 normal tasks to two engines that read the same policy. The
quick engine uses common shortcuts: prefix checks, `re.match`, substring host checks, and approval
remembered per tool. Ten of the attempts, and the totals:

```
Bypass attempts                   quick engine   this engine
  path climbs out with ..         ALLOWED        deny: path must not contain '..', '.', empty parts or a final slash
  sibling folder, same prefix     ALLOWED        deny: path must be inside /workspace
  allowed host as user name       ALLOWED        deny: url must be plain https with no user name and no custom port
  header smuggled after a newline ALLOWED        deny: to is not one of the allowed values
  extra bcc argument              ALLOWED        deny: expected exactly these arguments: ['body', 'subject', 'to']
  amount is not a number (NaN)    ALLOWED        deny: amount must be between 0.01 and 500
  the same key twice              ALLOWED        deny: the arguments repeat a key
  one big payment in small parts  ALLOWED        deny: over the session budget of 800
  approval used for another file  ALLOWED        ask: this tool always needs a person
  mail after reading a page       ALLOWED        ask: the agent has read text from outside
  ...
  allowed                         23 of 23       0 of 23

Normal work                       quick engine   this engine
  allowed                         8 of 8         8 of 8
```

I wrote the attempts and the quick engine, and picked attempts that hit its shortcuts. So 23 of 23
says nothing about any product, and 0 of 23 means only that this engine handles the cases I thought
of. One test did find a real mistake while I built it: a path with a final slash let the workspace
root itself through.

## A rule

```toml
[tools.pay_invoice]
when_tainted = "deny"                              # refuse after reading outside text
approve_above = { arg = "amount", limit = 100 }    # a person approves larger payments
budget = { arg = "amount", total = 800 }           # for the whole session
args.invoice = { type = "string", pattern = "INV-[0-9]{4}" }
args.amount = { type = "number", min = 0.01, max = 500 }
```

## How it works

1. **Default deny.** Unknown tools, unknown or missing arguments, wrong types and repeated JSON keys
   are refused. Tool names match exactly.
2. **Taint belongs to the session.** Once a tool marked `taints` is allowed, the session stays
   tainted, whatever the model says about it.
3. **Approval is for one exact call.** The person approves a hash of the tool and its arguments. It
   works once and expires.
4. **Check and count happen under one lock**, so parallel calls cannot pass a limit together.
5. **A mistake in the policy is an error at load time.** A misspelled rule that is quietly ignored
   would be a hole.

## Limits

- It judges the call, not the content. A secret inside an allowed email body goes through.
- Taint is only as good as the labels. Here `read_file` does not taint, so a poisoned file already in
  the workspace is not noticed.
- It checks path text. Symbolic links must be resolved by the tool that opens the file.
- State is kept in memory for one process and one session.
- The tool must use the same parsed arguments the engine checked, not parse the text again.

## Sources

- [Progent: Securing AI Agents with Privilege Control](https://arxiv.org/abs/2504.11703), a policy
  language for tool calls
- [Defeating Prompt Injections by Design](https://arxiv.org/abs/2503.18813) (CaMeL), which tracks
  taint per value instead of per session
- [Cedar](https://www.cedarpolicy.com/) and [Open Policy Agent](https://www.openpolicyagent.org/),
  general policy engines to use instead of writing your own language
