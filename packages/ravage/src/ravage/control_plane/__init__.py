"""
Staged, policy-neutral multi-tenant authorization and runner-protocol contracts.

Status:
    These modules define and test the future multi-tenant control-plane and
    runner-service boundary (tenant/org/actor identity, canonical command
    authorization requests/codecs, Ed25519 receipt attestation, replay
    registries, authenticated runner wire messages, and ``InProcessRunnerEngine``).

    They are **staged contracts** and are not yet invoked by the primary
    single-operator CLI runtime (``ravage attack`` / ``ravage scan``). See
    ``README.md`` in this directory and ``docs/architecture.md`` for runtime
    boundaries.
"""

__all__: list[str] = []
