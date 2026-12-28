# ADR 0002: Compute Multi-Role Union Before Drift Detection or Revocation

- **Status:** Accepted
- **Date:** 2025-05-01

## Context

Early scripts iterated per role and subtracted `roleMembers` from `targetGroupMembers` inside each role's loop. Whenever two roles mapped to the same downstream group, members of Role B appeared as unmanaged drift during Role A's pass.

## Decision

Resolve all role memberships first, invert the mapping by target `objectId`, and union expected member sets across every role governing a target before computing `grants` (`expected - current`) and `unmanaged` (`current - expected`).

## Consequences

- **Positive:** Eliminates false-positive drift alerts and prevents add/remove flapping on shared targets; fetches each target group's membership only once per run (halving Graph API calls).
- **Trade-off:** Shared targets must agree on `kind` and `syncMode` across all referencing roles, which is enforced at manifest load time by `PolicyValidationError`.
