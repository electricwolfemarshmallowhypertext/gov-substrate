# Audited Credential Rotation

Credential rotation preserves the existing database and audit history. It does
not permit a capability, actor, provider, adapter, witness, or workspace change.
An unlogged registry edit still fails closed.

Use a trusted operator channel, such as a restricted local socket or authenticated
TLS. Never pass replacement credentials through an agent-controlled path or
plaintext remote HTTP. The reference API does not add transport security itself.

## Operator Procedure

1. Prepare the replacement credentials in the trusted secret store. Keep the
   existing configuration available until the database commit is confirmed.
   Do not put either configuration, raw tokens, or request bodies in source
   control, shell history, logs, or audit reasons.
2. Using the current circuit-operator credential, call
   `Substrate.set_circuit(token, "global", "*", True, reason)`. Require confirmed
   worker shutdown. An actor-only stop or an unconfirmed shutdown is insufficient.
   The global stop revokes sessions, task identities, execution grants, and
   outstanding generation authority. Pending approvals cannot be resumed with
   those revoked sessions.
3. Using the current operator credential, call
   `Substrate.rotate_credentials(operator_token, credentials, reason)` or the
   operator-authenticated `POST /credentials/rotate` endpoint. The replacement
   dictionary contains `tokens` (token-to-existing-actor mapping), `operator_token`,
   `circuit_operator_token`, and `audit_reader_token`. Include `null` for a role
   that was not configured; rotation cannot add or remove roles. All credentials
   must be distinct, nonempty printable ASCII strings of at most 4096 characters.
   Generate strong random credentials; the example values below are placeholders.
4. Record the returned `event_id` and `registry_hash`. The old process retires:
   it will not execute further actions or accept a second rotation. Replace the
   trusted configuration and restart using the same database, workspace,
   adapters, supervisor, and witness. Deployments must provide their own secure
   configuration staging and service restart mechanism.
5. Verify the entire existing history with the new configuration. The global
   stop remains active. Use the current circuit-operator credential to reset it
   explicitly, then issue new sessions and grants. Never retry an interrupted
   action or restore an old approval automatically.

The request body has this shape. Supply it from a private file or secret store,
not inline in a command:

```json
{
  "credentials": {
    "tokens": {"NEW_RANDOM_ACTOR_TOKEN": "existing-actor"},
    "operator_token": "NEW_RANDOM_OPERATOR_TOKEN",
    "circuit_operator_token": "NEW_RANDOM_CIRCUIT_TOKEN",
    "audit_reader_token": null
  },
  "reason": "scheduled credential maintenance"
}
```

An individual role can be rotated while other roles retain their existing
credentials. At least one credential must change. Retired credentials cannot
be reused or reassigned to another actor or role, including after later rotations.
Rotation requires at most one bootstrap token per actor, matching the registry
loader's format. Legacy direct-constructor configurations with multiple aliases
are rejected rather than silently dropping an unaudited alias. Task-only
configurations can retain an empty bootstrap-token mapping.

## History and Failure Handling

The transition is one append-only audit event under the previous registry hash.
It records the previous and next registry material with credential hashes only.
The verifier follows those authorized credential-only transitions and requires
the final registry hash to match the running configuration. Existing event IDs,
bytes, hashes, and witness bindings are not rewritten. Software without support
for these transitions must not be used to resume this database.

The transition requires an intact audit chain and a current state matching its
verified snapshot. A confirmed global stop and absence of active authority are
checked inside the same SQLite write transaction as the append. Existing witness
verification and append checks remain mandatory when a witness is configured.

If a write or witness check fails, the request cannot report success and that
process remains retired. Do not reset the stop. If the database transaction did
not commit, restart with the old configuration. If it committed but the response
or configuration update was lost, the prepared new configuration verifies the
same database and exposes the transition receipt through the audit API. The old
configuration then fails verification. Neither path silently resumes execution.

If an external witness advanced before a database commit failed, its head may
disagree with the database. That is the existing witness/SQLite failure boundary;
rotation does not bypass it. Keep the deployment stopped and reconcile using the
trusted recovery procedure. Never disable the witness, edit prior events, or
discard the database to make verification pass.

This operation does not rotate provider gateway secrets, TLS certificates, or
external secret stores. Those are different authority and deployment boundaries.

## Local Regression Tests

Run `python -m pytest -q tests/test_credential_rotation.py` for the deterministic
history, authorization, failure, and concurrency cases.

The optional real-execution test needs a trusted Linux/Docker host and local
images, including `python:3.12.10-slim-bookworm` for the workers. Prepare that
image before the run; runtime never pulls it. Build the runner from the repository root:

```sh
docker build -f tests/credential_rotation.Dockerfile -t gov-substrate-credential-rotation:local .
mkdir -p dist/credential-rotation
docker run --rm --pull never --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --tmpfs /tmp:rw,nosuid,size=128m \
  -e GOV_ROTATION_DOCKER=1 -e GOV_ROTATION_PROOF=/proof/rotation-proof.json \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$PWD/dist/credential-rotation:/proof" gov-substrate-credential-rotation:local
```

The runner is trusted because Docker control is host-level authority. It starts
only uniquely named test workers; those workers have no network, Docker socket,
credentials, or writable root filesystem. No host ports or model calls are used.
Two real SMTP deliveries, actual HTTP authorization/execution requests, and two
Docker SIGKILL/removal sequences are checked around rotation and restart. The
test recomputes the complete audit chain and retains a credential-free proof.
Its runtime probe does not claim an independent external witness; the witness
failure and binding paths are covered separately by deterministic tests.
