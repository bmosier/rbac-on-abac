"""Zero-cloud interactive CLI simulation demonstrating RBAC-on-ABAC end-to-end."""

from __future__ import annotations

import sys
from io import StringIO
from pathlib import Path
from typing import TextIO

from rbac_on_abac.models import SyncReport, UserRecord
from rbac_on_abac.policy import load_policy_manifest
from rbac_on_abac.reconciler import InMemoryDirectory, RbacReconciler
from rbac_on_abac.reporter import render_markdown_report
from rbac_on_abac.rule_compiler import ENTRA_MAX_RULE_LENGTH, compile_entra_dynamic_rule


def _default_manifest_path() -> Path:
    return Path(__file__).resolve().parents[2] / "policies" / "roles.example.json"


def _banner(out: TextIO, title: str) -> None:
    bar = "=" * 76
    out.write(f"\n{bar}\n  {title}\n{bar}\n")


def run_demo(out: TextIO | None = None) -> tuple[SyncReport, SyncReport]:
    """Run Entra rule compilation, dry-run drift audit, and live reconciliation in memory."""
    stream = out if out is not None else sys.stdout
    manifest = load_policy_manifest(_default_manifest_path())

    stream.write("\nRBAC-on-ABAC — Entitlement Synchronization & Drift Auditor (Local Demo)\n")
    stream.write("Zero Azure/Exchange credentials required | Pure-Python directory simulator\n")

    # 1. Compile Entra ID Dynamic Security Group membership rules & validate 3,072-char cap
    _banner(stream, "1. Compiled Entra ID Dynamic Membership Rules (3,072-char Validated)")
    for role in manifest.roles:
        expr = compile_entra_dynamic_rule(role.abac_rule)
        stream.write(
            f"  {role.name:18s} ({len(expr):3d}/{ENTRA_MAX_RULE_LENGTH} chars): {expr}\n"
        )

    # 2. Seed synthetic directory users & realistic pre-existing access drift
    users = [
        UserRecord(
            "u-01",
            "alice@contoso.com",
            "Alice Rivera",
            "EMP-101",
            "Platform Engineering",
            "US",
        ),
        UserRecord("u-02", "ben@contoso.com", "Ben Lindqvist", "EMP-102", "Data Services", "SE"),
        UserRecord(
            "u-03",
            "clara@contoso.com",
            "Clara Novak",
            "EMP-103",
            "Sales Development",
            "DE",
        ),
        UserRecord(
            "u-04",
            "devon@contoso.com",
            "Devon Brooks",
            "EMP-104",
            "Sales Development",
            "US",
        ),
        UserRecord("u-05", "elena@contoso.com", "Elena Sato", "EMP-105", "Finance", "US"),
        # Disabled departed user who still holds stale group memberships!
        UserRecord(
            "u-06",
            "former@contoso.com",
            "Former Employee",
            "EMP-099",
            "Platform Engineering",
            "US",
            account_enabled=False,
        ),
        # Service/shadow account with NO EmployeeId manually added to a privileged group!
        UserRecord(
            "u-07",
            "svc-shadow@contoso.com",
            "Shadow Service Acct",
            None,
            "Platform Engineering",
            "US",
            account_enabled=True,
        ),
    ]

    initial_memberships = {
        # SG_SSO_Base_Apps (strict): missing Clara & Devon; still contains disabled u-06!
        "20000000-0000-4000-8000-000000000001": {"u-01", "u-02", "u-05", "u-06"},
        # SG_Observability_APM (strict): contains shadow account u-07 without EmployeeId!
        "20000000-0000-4000-8000-000000000010": {"u-01", "u-07"},
        # SG_Product_Analytics (additive, shared by Engineering + DataServices): has Finance u-05 (unmanaged drift)
        "20000000-0000-4000-8000-000000000011": {"u-01", "u-02", "u-05"},
        # SG_CRM_Users (additive): has legacy manual grant for Finance u-05
        "20000000-0000-4000-8000-000000000030": {"u-03", "u-05"},
        # emea-sdr@contoso.com (strict): Devon (US) transferred out of EMEA but wasn't removed!
        "30000000-0000-4000-8000-000000000002": {"u-03", "u-04"},
    }

    directory = InMemoryDirectory(manifest, users, initial_memberships)
    reconciler = RbacReconciler(manifest, directory)

    # 3. Dry-run audit (default safe mode)
    _banner(stream, "2. Dry-Run Reconciliation & Unmanaged Drift Audit")
    dry_report = reconciler.reconcile(apply_changes=False)
    stream.write(render_markdown_report(dry_report, directory.users))

    # 4. Apply reconciliation & verify idempotency on second pass
    _banner(stream, "3. Apply Changes & Verify Post-Sync Convergence")
    applied_report = reconciler.reconcile(apply_changes=True)
    verify_report = reconciler.reconcile(apply_changes=False)
    stream.write(
        f"  Applied {applied_report.total_grants} grant(s) and "
        f"{applied_report.total_revocations} strict revocation(s).\n"
    )
    stream.write(
        f"  Post-sync verification -> pending grants={verify_report.total_grants}, "
        f"pending strict revocations={verify_report.total_revocations}, "
        f"retained additive unmanaged drift={verify_report.total_unmanaged} (flagged for review).\n"
    )
    return dry_report, applied_report


def main() -> int:
    """CLI entry point."""
    buf = StringIO()
    run_demo(buf)
    sys.stdout.write(buf.getvalue())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
