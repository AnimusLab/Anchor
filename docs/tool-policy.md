# Authorizing tool arguments

`@guard` recognises known-bad text. It cannot prove a call is safe, and rephrased payloads can pass it.
For any tool that writes, spends, deletes or reaches the network, declare what is allowed:

```python
from anchor import HttpsHost, IntRange, OneOf, tool_policy

@tool_policy(table=OneOf("orders", "invoices"), limit=IntRange(1, 100))
def read_rows(table, limit): ...
```

Every parameter needs a rule (`self` and `cls` on methods do not). Anything that does not satisfy its rule
raises `PolicyViolation` before the function runs.

A policy does not replace safe APIs inside the tool: use parameterised SQL, argument lists without a shell,
and disable HTTP redirects. `PathWithin` checks at call time, not when the file is opened. Policy refusals
are not yet written to the Decision Audit Chain.

## Ledger checkpoints

A ledger file cannot show that its own tail was removed. Set `ANCHOR_DAC_CHECKPOINT` to a file on storage
the audited process cannot rewrite (append-only or write-once); on the same writable disk it adds little.
