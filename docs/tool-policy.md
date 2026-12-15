
# Authorizing tool arguments

`@guard` recognises known-bad text. It cannot prove a call is safe, and rephrased payloads can pass it.
For any tool that writes, spends, deletes or reaches the network, declare what is allowed:

```python
from anchor.toolpolicy import HttpsHost, IntRange, OneOf, PathWithin, tool_policy

@tool_policy(table=OneOf("orders", "invoices"), limit=IntRange(1, 100))
def read_rows(table, limit): ...
```

Every parameter needs a rule; anything that does not satisfy it raises `PolicyViolation`.

A policy does not replace safe APIs inside the tool: use parameterised SQL, argument lists with
`shell=False`, and disable HTTP redirects. `PathWithin` checks at call time, not at file-open time.
Policy refusals are not yet written to the Decision Audit Chain.

## Ledger checkpoints

A ledger cannot show that its own tail was removed. Set `ANCHOR_DAC_CHECKPOINT` to a file on storage the
audited process cannot rewrite (append-only or write-once). On the same writable disk it adds little.
Verification compares against the latest checkpoint, so protect that storage from truncation too.
