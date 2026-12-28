# RBAC-on-ABAC — Entra ID & Exchange Online Entitlement Governance

[![CI](https://github.com/bmosier/rbac-on-abac/actions/workflows/ci.yml/badge.svg)](https://github.com/bmosier/rbac-on-abac/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![PowerShell 7](https://img.shields.io/badge/PowerShell-7.2%2B-5391FE?logo=powershell&logoColor=white)](runbooks/Invoke-RbacOnAbacSync.ps1)
[![IaC: Bicep](https://img.shields.io/badge/IaC-Azure%20Bicep-0078D4?logo=microsoftazure&logoColor=white)](infra/main.bicep)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**RBAC-on-ABAC** is a declarative Policy-as-Code entitlement engine and Azure Automation runbook suite that bridges **Attribute-Based Access Control (Entra ID Dynamic Security Groups)** with **Role-Based Access Control (downstream Security Groups, Mail-Enabled Security Groups, and Exchange Online Distribution Lists)**.

### Why RBAC-on-ABAC?

Microsoft Entra ID Dynamic Security Groups excel at classifying users automatically from HRIS-synced attributes (`department`, `country`, `employeeId`, `accountEnabled`). However, enterprise SaaS integrations (Okta push groups, legacy application Security Groups, Mail-Enabled Security Groups, and Exchange Online Distribution Lists) frequently **do not support nested dynamic groups** or require flat group membership.

RBAC-on-ABAC solves this gap cleanly:
1. **ABAC Layer (Policy-as-Code → Entra Dynamic Groups):** Compiles declarative JSON role definitions into compact Entra ID `-in [...]` membership rules and enforces Microsoft's **3,072-character expression limit** at CI time.
2. **RBAC Layer (Multi-Role Union Reconciliation):** Reconciles dynamic role membership into downstream Security Groups and Exchange Distribution Lists using O(1) set differences (`HashSet<string>` / Python `set`) across the **union** of all governing roles per target.
3. **Drift Auditing & Safe Enforcement:** Defaults to dry-run mode, detects unmanaged shadow-IT / legacy manual assignments (`~~`), and supports per-target **`additive`** (flag drift for review) vs. **`strict`** (automatically revoke unauthorized members) governance policies.

---

## Architecture

```mermaid
flowchart TB
    subgraph PolicyLayer["1. Policy-as-Code & Validation (CI)"]
        direction LR
        Manifest["policies/roles.example.json (Declarative Role & Target Map)"]
        Compiler["Entra Rule Compiler (3,072-char Cap Validator)"]
        Manifest --> Compiler
    end

    subgraph AbacLayer["2. ABAC Layer (Microsoft Entra ID)"]
        direction LR
        HRIS["HRIS-Synced Attributes (department, country, employeeId)"]
        DSG["Dynamic Security Groups (DSG_Base, DSG_Engineering, DSG_SDR_*)"]
        HRIS --> DSG
    end

    subgraph SyncLayer["3. RBAC Reconciliation Engine (Azure Automation Managed Identity)"]
        direction LR
        Runbook["Invoke-RbacOnAbacSync.ps1 (PowerShell 7 + .NET HashSet)"]
        Union["Multi-Role Union & Set Diff (++ Grants | ~~ Drift | -- Strict Revoke)"]
        Runbook --> Union
    end

    subgraph Targets["4. Downstream Entitlements & Audit Trail"]
        direction LR
        SG["Entra Security Groups (SaaS / Okta Push Groups)"]
        MESG["Mail-Enabled Security Groups (CRM / App Access)"]
        EXO["Exchange Online Distribution Lists"]
        LAW["Log Analytics & Compliance Drift Reports (MD / JSON)"]
    end

    Compiler -.->|"Validated DSG rules"| DSG
    Manifest --> Runbook
    DSG -->|"Graph API (Read)"| Runbook
    Union -->|"Graph API"| SG
    Union -->|"Graph API"| MESG
    Union -->|"Exchange Online API"| EXO
    Union --> LAW
```

### Multi-Role Union Reconciliation Flow

```mermaid
sequenceDiagram
    autonumber
    participant Scheduler as Azure Automation Schedule
    participant Engine as RBAC Reconciler
    participant Graph as Microsoft Graph API
    participant Exchange as Exchange Online API
    participant Audit as Drift Report / Log Analytics

    Scheduler->>Engine: Trigger sync (Dry-Run or ApplyChanges)
    Engine->>Graph: Read members of every governing DSG_* role
    Engine->>Engine: Compute union of expected members per unique target
    Engine->>Graph: Read current target Security Group & DL members
    Engine->>Engine: HashSet diff -> Grants (++), Unmanaged Drift (~~), Strict Revocations (--)
    Engine->>Graph: Add/Remove Security Group members (when ApplyChanges enabled)
    Engine->>Exchange: Add/Remove Distribution List members (when ApplyChanges enabled)
    Engine->>Audit: Emit Markdown & JSON compliance drift summary
```

---

## Quickstart (Zero Cloud Required — 10 Seconds)

The Python policy engine, Entra rule compiler, drift reconciler, and enterprise simulator have **zero third-party runtime dependencies**:

```bash
git clone https://github.com/bmosier/rbac-on-abac.git
cd rbac-on-abac

# Run the interactive zero-cloud simulation (compiles Entra rules, runs dry-run drift
# audit across 7 synthetic users, applies sync, and verifies convergence)
make demo

# Run the full test suite
make test
```

### PowerShell 7 Rule Compiler & Production Runbook

```powershell
# Compile & validate Entra Dynamic Security Group rules against the 3,072-char cap
./runbooks/New-EntraDynamicRule.ps1 -PolicyPath ./policies/roles.example.json

# Dry-run reconciliation (default safe mode — zero directory mutations)
./runbooks/Invoke-RbacOnAbacSync.ps1 `
  -PolicyPath ./policies/roles.example.json `
  -ExchangeOrganization contoso.onmicrosoft.com

# Apply grants and strict revocations
./runbooks/Invoke-RbacOnAbacSync.ps1 `
  -PolicyPath ./policies/roles.example.json `
  -ExchangeOrganization contoso.onmicrosoft.com `
  -ApplyChanges
```

---

## Implemented Engineering Patterns

| Pattern | Implementation | Where |
| :--- | :--- | :--- |
| **Policy-as-Code Manifest** | Externalizes roles, ABAC predicates, target GUIDs, kinds, and sync modes into schema-validated JSON instead of hardcoded scripts. | [`policies/roles.example.json`](policies/roles.example.json), [`src/rbac_on_abac/policy.py`](src/rbac_on_abac/policy.py) |
| **Entra Rule Compiler & Guardrail** | Compiles concise `-in [...]` expressions and fails fast in CI before a rule exceeds Entra ID's 3,072-character ceiling. | [`src/rbac_on_abac/rule_compiler.py`](src/rbac_on_abac/rule_compiler.py), [`runbooks/New-EntraDynamicRule.ps1`](runbooks/New-EntraDynamicRule.ps1) |
| **Multi-Role Union Set Math** | Unions all governing roles per target before computing `current - expected`, eliminating false drift alerts on shared groups. | [`src/rbac_on_abac/reconciler.py`](src/rbac_on_abac/reconciler.py), [`runbooks/Invoke-RbacOnAbacSync.ps1`](runbooks/Invoke-RbacOnAbacSync.ps1) |
| **Graduated Enforcement (`additive` vs `strict`)** | Allows legacy groups to onboard safely in audit-only additive mode before enabling automated strict revocation. | [`src/rbac_on_abac/reconciler.py`](src/rbac_on_abac/reconciler.py) |
| **Passwordless Azure Automation IaC** | Deploys an Automation Account with `disableLocalAuth: true`, System-Assigned Managed Identity, Log Analytics job diagnostics, and schedule. | [`infra/main.bicep`](infra/main.bicep) |

---

## Architecture Decision Records (ADRs)

- [ADR 0001 — Layering RBAC Reconciliation Over Entra ID ABAC Dynamic Groups](docs/adr/0001-rbac-layered-over-entra-abac.md)
- [ADR 0002 — Multi-Role Union Set Differences for Zero False-Positive Drift](docs/adr/0002-multi-role-union-drift-detection.md)
- [ADR 0003 — Declarative Policy Manifests & Dry-Run-by-Default Governance](docs/adr/0003-declarative-policy-and-dry-run-default.md)
- [System Architecture Deep Dive](docs/architecture.md)

---

## License

MIT — see [LICENSE](LICENSE).
