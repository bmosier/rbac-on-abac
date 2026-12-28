"""Compliance drift and reconciliation report renderers (Markdown and JSON)."""

from __future__ import annotations

import json
from typing import Any

from rbac_on_abac.models import SyncReport, UserRecord


def _fmt_user(uid: str, users: dict[str, UserRecord]) -> str:
    user = users.get(uid)
    if user is None:
        return uid
    emp = user.employee_id or "No-EmpId"
    return f"{user.display_name} <{user.user_principal_name}> ({emp})"


def render_markdown_report(
    report: SyncReport,
    users: dict[str, UserRecord] | None = None,
) -> str:
    """Render a `SyncReport` as a clean Markdown compliance summary."""
    user_map = users or {}
    mode_label = "DRY-RUN (no mutations)" if report.dry_run else "APPLIED"
    lines = [
        "# RBAC-on-ABAC Compliance & Drift Report",
        "",
        f"- **Mode:** {mode_label}",
        f"- **Generated (UTC):** `{report.generated_at}`",
        f"- **Pending/Applied Grants (`++`):** {report.total_grants}",
        f"- **Unmanaged Drift Detected (`~~`):** {report.total_unmanaged}",
        f"- **Strict Revocations (`--`):** {report.total_revocations}",
        "",
        "## Target Entitlement Summary",
        "",
        "| Target | Kind | Sync Mode | Governing Roles | ++ Grants | ~~ Unmanaged | -- Revocations |",
        "| :--- | :--- | :--- | :--- | ---: | ---: | ---: |",
    ]
    for diff in report.target_diffs:
        roles_str = ", ".join(diff.governing_roles)
        lines.append(
            f"| `{diff.target.name}` | `{diff.target.kind}` | `{diff.target.sync_mode}` "
            f"| {roles_str} | {len(diff.grants_to_add)} | {len(diff.unmanaged_member_ids)} "
            f"| {len(diff.revocations_to_remove)} |"
        )

    lines.append("")
    lines.append("## Detailed Actions & Drift")
    lines.append("")
    for diff in report.target_diffs:
        if not diff.grants_to_add and not diff.unmanaged_member_ids:
            continue
        lines.append(f"### `{diff.target.name}` ({diff.target.sync_mode})")
        for uid in diff.grants_to_add:
            lines.append(f"- `++` Grant: {_fmt_user(uid, user_map)}")
        for uid in diff.revocations_to_remove:
            lines.append(f"- `--` Revoke (strict): {_fmt_user(uid, user_map)}")
        retained_unmanaged = set(diff.unmanaged_member_ids) - set(diff.revocations_to_remove)
        for uid in sorted(retained_unmanaged):
            lines.append(f"- `~~` Unmanaged drift (additive — review): {_fmt_user(uid, user_map)}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def render_json_report(report: SyncReport) -> str:
    """Serialize a `SyncReport` into machine-readable JSON for SIEM / CI ingestion."""
    payload: dict[str, Any] = {
        "generatedAt": report.generated_at,
        "dryRun": report.dry_run,
        "summary": {
            "totalGrants": report.total_grants,
            "totalUnmanaged": report.total_unmanaged,
            "totalRevocations": report.total_revocations,
        },
        "roleMemberCounts": report.role_member_counts,
        "targets": [
            {
                "name": d.target.name,
                "objectId": d.target.object_id,
                "kind": d.target.kind,
                "syncMode": d.target.sync_mode,
                "governingRoles": list(d.governing_roles),
                "grantsToAdd": list(d.grants_to_add),
                "unmanagedMemberIds": list(d.unmanaged_member_ids),
                "revocationsToRemove": list(d.revocations_to_remove),
                "applied": d.applied,
            }
            for d in report.target_diffs
        ],
    }
    return json.dumps(payload, indent=2)
