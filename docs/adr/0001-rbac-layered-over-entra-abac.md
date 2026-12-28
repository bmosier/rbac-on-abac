# ADR 0001: Layer RBAC Reconciliation Over Entra ID ABAC Dynamic Groups

- **Status:** Accepted
- **Date:** 2025-05-01

## Context

Many downstream SaaS SSO connectors (such as Okta Push Groups), legacy application Security Groups, and Exchange Online Distribution Lists cannot consume nested Entra ID Dynamic Security Groups directly. Maintaining manual group assignments per hire/transfer/termination creates widespread privilege creep.

## Decision

Separate identity classification from entitlement delivery:
- Use Entra ID Dynamic Security Groups (`DSG_*`) as the authoritative **ABAC role layer** driven by HRIS attributes.
- Run a scheduled, Managed-Identity Azure Automation reconciler to project role memberships into flat downstream Security Groups and Distribution Lists.

## Consequences

- **Positive:** Birthright and transfer access updates automatically from HRIS truth without rewriting SaaS integrations; full audit visibility into unmanaged manual grants.
- **Trade-off:** Introduces bounded synchronization latency equal to the Azure Automation schedule interval (default 4 hours).
