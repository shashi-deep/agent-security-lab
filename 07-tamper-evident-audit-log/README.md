# 07 tamper-evident audit log

A log writer and verifier for agent actions. The verifier names the entry that was edited, deleted, moved,
copied or cut off.

After an incident, the agent's action log is the evidence. If the agent, or whoever took it over, can
write to that file, any line can be changed. The log has to show where that happened.

## Run it

```
uv run python 07-tamper-evident-audit-log/demo.py
uv run pytest 07-tamper-evident-audit-log
```

The demo tampers with an eight-entry log and compares three designs:

```
tampering                     hash chain   + signatures   + checkpoints kept elsewhere
nothing changed               passes       passes         passes
edit entry 5                  caught       caught         caught
edit entry 5, fix hashes      NOT NOTICED  caught         caught
delete entry 5                caught       caught         caught
delete entry 5, fix hashes    NOT NOTICED  caught         caught
swap entries 3 and 6          caught       caught         caught
copy entry 3 to the end       caught       caught         caught
add an unsigned entry         NOT NOTICED  caught         caught
cut off entries 7 and 8       NOT NOTICED  NOT NOTICED    caught
rewrite 5-8 with stolen key   NOT NOTICED  NOT NOTICED    caught
```

A plain hash chain only detects changes by someone who does not recompute the hashes. Part of what the
full verifier reports:

```
  delete entry 5
    DELETED    entry 5, no line: missing, with later entries present
  swap entries 3 and 6
    MOVED      entry 6, line 3: signed, but not in its place
    MOVED      entry 3, line 6: signed, but not in its place
  cut off entries 7 and 8
    TRUNCATED  entry 7, no line: a checkpoint proves entries up to 8 existed
  rewrite 5-8 with stolen key
    REWRITTEN  entry 8, line 8: signed, but history between entries 5 and 8 was replaced
```

## How it works

1. Each entry has a number, the hash of the line before it, and an Ed25519 signature over all of its
   content. A genuine entry proves its own place, so one bad line does not hide the rest.
2. The verifier matches unsigned lines to missing numbers. A match is an edit. A missing number with
   no line is a deletion. A signed line out of order was moved.
3. A checkpoint is a signed copy of the newest number and hash. Because of the chain, that one hash
   commits to every entry before it.
4. Each line must be exactly the canonical JSON that was signed, so a duplicate key, an added space or a
   respelled signature counts as an edit.

## What truncation detection needs

A log cannot prove its own length. If the last entries are cut off, what is left is a valid, shorter
log. Detecting this needs a checkpoint stored where the log's owner cannot rewrite it: another account,
write-once storage, or a public transparency log.

Entries written after the newest stored checkpoint can still be removed without being noticed, and a test
shows this. More frequent checkpoints make the gap smaller but do not close it.

## Limits

- A stolen signing key can write anything from now on. It cannot change what an earlier checkpoint
  covers, and the verifier can only place such a rewrite between two checkpoints.
- The log proves what was written. It does not prove that the entries are true or complete, and an agent
  that skips logging leaves no gap. Write the log from the process that runs the tools.
- One writer at a time. A line torn by a crash makes the next open fail until someone looks at it.
- Edits to the last entries can only be called edits if a checkpoint covers them. Otherwise they are
  reported as unsigned lines.
- The key is held in memory here. Key storage and rotation are not covered.

## Sources

- [Crosby and Wallach, Efficient Data Structures for Tamper-Evident Logging](https://www.usenix.org/legacy/event/sec09/tech/full_papers/crosby.pdf) (2009)
- [RFC 9162, Certificate Transparency 2.0](https://www.rfc-editor.org/rfc/rfc9162): signed tree heads, a
  stronger version of the checkpoint used here
- [RFC 5848, Signed Syslog Messages](https://www.rfc-editor.org/rfc/rfc5848)
- [Rekor](https://github.com/sigstore/rekor), a public transparency log that can hold checkpoints
