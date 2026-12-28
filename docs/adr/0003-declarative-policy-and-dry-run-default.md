# ADR 0003: Declarative Policy Manifests & Dry-Run-by-Default Governance

- **Status:** Accepted
- **Date:** 2025-05-01

## Context

Embedding role-to-group GUID hashtables directly inside PowerShell runbooks mixes policy changes with engine code changes, complicates code review, and increases the risk of accidental production revocations during onboarding of legacy groups.

## Decision

1. Externalize all role rules, target GUIDs, target kinds, and sync modes into a versioned JSON manifest validated in CI.
2. Default both the Python reconciler and `Invoke-RbacOnAbacSync.ps1` to **dry-run mode** unless explicitly invoked with `apply_changes=True` / `-ApplyChanges`.
3. Support per-target `syncMode`: `"additive"` (auto-grant missing members, log unmanaged drift for review) and `"strict"` (auto-grant and auto-revoke unmanaged members).

## Consequences

- **Positive:** Security & IT teams can onboard legacy groups safely in `additive` mode, review unmanaged drift reports with app owners, and flip individual targets to `strict` via a one-line PR.
- **Trade-off:** Requires keeping the manifest synchronized when new target groups are created in Entra ID or Exchange Online.
