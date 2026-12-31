# Tool Execution and Emergency Stops

Tool admission and the one-use grant commit under the substrate execution lock.
The registered adapter's synchronous `execute()` runs after that lock is
released. Final outcome publication takes the lock again and verifies the
current state before appending its separate audit event.

Adapters are trusted host-side code. Their identity and validation methods must
be bounded and must not perform external I/O. Validation is part of admission;
external execution belongs in `execute()`.

## Outstanding Calls During Shutdown

A circuit trip revokes the matching authority and invokes the runtime supervisor
without waiting for an outstanding adapter to return. It targets global, actor
(including delegated descendants), or tool-capability calls as appropriate.
Provider and unrelated capability stops do not cancel unrelated tool calls.
HTTP requests and object publication use the same admission and settlement
boundary, with the `network` capability rather than the `tool` capability.

The worker shutdown results and pending tool event IDs are separate evidence.
While a matching call is outstanding, `shutdown_confirmed` is false even if the
worker has already been killed and removed. Circuit reset remains blocked.
The runtime does not claim to have force-killed an arbitrary Python thread.
Adapters must provide their own bounded external I/O.

When a revoked call returns, its observed result is retained but is not accepted
as a successful invocation: the response and audit outcome are `unconfirmed`
with `error: execution_revoked`. A call revoked before dispatch is never passed
to the adapter. Once all affected calls have returned and their outcomes have
been audited, a new shutdown receipt confirms settlement, but only if the
worker supervisor's shutdown was already confirmed. It does not reset the
circuit or restore sessions and grants.

An adapter that never returns leaves shutdown unconfirmed. An audit-write
failure also prevents confirmation. Keep admission stopped and use the trusted
service recovery procedure; do not clear a latch or edit the database to claim
success. Outstanding admissions are recorded in the audit transaction, not only
in process memory. Another substrate instance using the same database observes
them, and restart reconciliation cannot silently confirm their settlement.
Restart reconciliation can establish that local workers are gone, but it does
not establish whether a remote business effect occurred. An admission with no
audited outcome remains unresolved; this implementation does not invent a
recovery acknowledgement for it.

Worker creation can also remain uncertain when the runtime control connection
fails before a worker identity is confirmed. An empty listing after restart is
not proof that an asynchronous creation was cancelled. Reconciliation retains
the stopped circuit until it has a confirmed stop result for the affected
generation and a concrete worker identity, matching the recorded runtime where
available. A missing shutdown receipt is not treated as successful shutdown.
This can intentionally leave recovery blocked when the provider cannot supply
the required evidence; do not edit the database to clear that uncertainty.

## External Effect Reporting

An allow decision is permission, not proof of completion. The separate execution
outcome uses:

- `succeeded`: the adapter received its defined success acknowledgement.
- `partial`: there is evidence of some effects but not the complete request.
- `failed`: the adapter has an explicit rejection or did not dispatch.
- `unconfirmed`: the adapter cannot establish the external result, or its
  completion arrived after revocation.

An adapter can raise `ToolExecutionError(outcome, reason, evidence)` to supply
non-sensitive effect metadata. That metadata is returned and bound into the
audit event. It must not include credentials, request contents, or private
recipient identities. Unexpected adapter exceptions and upstream tool errors
are unconfirmed; an exception alone is not proof of zero effects.

The SMTP adapter reports accepted/refused recipient counts and the message hash
for partial delivery. It reports a rejected envelope or DATA transaction as
failed. If the connection disappears before the DATA acknowledgement, delivery
is unconfirmed even if a receiver actually stored the message. A QUIT failure
after a successful DATA acknowledgement does not undo the accepted delivery.
SMTP acceptance is not proof of final mailbox delivery.

HTTP destination checks and connection establishment failures before dispatch
are reported as failed. A lost response or an oversized response after dispatch
is unconfirmed: the receiver may already have acted. No effect is retried.

A filesystem replacement followed by a failed directory synchronization is
also unconfirmed. The published bytes and hash are recorded and the exact
workspace transition is verified, without claiming the write is durable.

Never automatically retry a partial or unconfirmed effect with a fresh grant.
Reusing the consumed grant remains denied. Reconcile the receiver's evidence
first; general downstream idempotency and compensation are separate application
contracts, not guarantees created by a one-use grant.

## Regression Tests

`tests/test_tool_shutdown.py` uses events rather than sleeps to place circuit
trips during execution and between admission and dispatch. The SMTP regressions
use a real local receiver, including refusal and lost-acknowledgement cases.
`tests/test_external_execution_consistency.py` covers HTTP/publication shutdown,
response ambiguity, approval consumption, read snapshots, initialization, and
filesystem publication. Cross-instance pending admissions and restart behavior
are covered by `tests/test_external_execution_multi_instance.py`.

The opt-in `tests/test_tool_runtime_controls.py` runs real HTTP requests and SMTP
delivery, stops a real SIGTERM-resistant Docker worker during an outstanding
adapter call, verifies SIGKILL/removal and late-completion rejection, and
recomputes the audit chain. Enable it with `GOV_TOOL_DOCKER=1` only in the
trusted Docker test runner; `GOV_TOOL_PROOF` selects a local proof destination.
