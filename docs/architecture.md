# RBAC-on-ABAC Architecture Deep Dive

## 1. Two-Layer Access Governance Model

| Layer | Mechanism | Responsibility |
| :--- | :--- | :--- |
| **ABAC Layer** | Microsoft Entra ID Dynamic Security Groups (`DSG_*`) | Classifies active employees into functional roles automatically from HRIS-synced attributes (`department`, `country`, `employeeId`, `accountEnabled`). |
| **RBAC Layer** | Reconciliation Engine (`Invoke-RbacOnAbacSync.ps1` / `RbacReconciler`) | Maps role membership onto downstream Security Groups, Mail-Enabled Security Groups, and Exchange Online Distribution Lists while auditing unmanaged drift. |

## 2. Why Multi-Role Union Matters

Suppose both `DSG_Engineering` and `DSG_DataServices` grant access to `SG_Product_Analytics`.
A naive role-by-role loop evaluating `SG_Product_Analytics` inside `DSG_Engineering` would flag every `DSG_DataServices` member as "unmanaged" — and in strict mode would **remove them**, only for the `DSG_DataServices` pass to re-add them (membership flapping).

RBAC-on-ABAC inverts the reconciliation loop:
1. Resolve membership for every role once.
2. Invert the policy graph to map `targetObjectId -> Union(members of all governing roles)`.
3. Compute a single authoritative `grants = expected - current` and `unmanaged = current - expected` per target.

## 3. Entra ID Dynamic Rule 3,072-Character Guardrail

Entra ID rejects Dynamic Security Group rules exceeding **3,072 characters**. Using repeated `(user.department -eq "...") or ...` clauses exhausts this limit quickly in enterprises with dozens of departments. Both the Python and PowerShell rule compilers emit compact `(user.department -in [...])` predicates and fail fast in CI if any role approaches or exceeds 3,072 characters.
