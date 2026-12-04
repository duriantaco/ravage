# `ravage.control_plane` — Staged Control-Plane & Runner Contracts

**Status:** Staged / experimental foundation contracts (fully unit-tested; **not yet wired into the primary single-operator CLI runtime** `ravage attack` / `ravage scan`).

## Purpose

This package defines policy-neutral, multi-tenant authorization and runner execution contracts for future control-plane/runner separation without coupling to a specific deployment backend or IAM policy engine.

## Modules

- `identity.py` — Immutable tenant, organization, user, and authenticated actor-context value types (`TenantId`, `OrganizationId`, `UserId`, `ActorContext`).
- `authorization_contracts.py` — Canonical command authorization request/decision schemas and SHA-256 payload hashing.
- `authorization_codec.py` — Strict canonical JSON encoding/decoding for authorization payloads.
- `authorization_attestation.py` — Ed25519 authorization receipt signing and keyring verification.
- `authorization_state.py` — Authoritative resource lifecycle/scope contracts (`ResourceScopeResolver`, `AuthoritativeResourceState`) and process-local replay protection (`ProcessLocalCommandReplayRegistry`).
- `runner_protocol.py` — Authenticated wire envelopes, Ed25519 message signing/key rotation, lease fencing, heartbeat tracking, nonce replay protection, and result receipt registries.
- `runner_service.py` — Public in-process runner execution boundary (`InProcessRunnerEngine`, `RunnerWorkloadV1`, `RunnerResultV1`) enforcing scope, lease, capability, and idempotency invariants.

## Verification

```bash
pytest \
  packages/ravage/tests/test_control_plane_authorization_contracts.py \
  packages/ravage/tests/test_control_plane_runner_protocol.py \
  packages/ravage/tests/test_runner_service.py
```

For the active single-operator production runtime (`ai_agent.py` base loop and unified `autonomous_graph/entrypoint.py`), see [Architecture](../../../../../docs/architecture.md).
