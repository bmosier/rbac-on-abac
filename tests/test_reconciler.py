"""Tests for multi-role union reconciliation, drift detection, and dry-run vs strict apply."""

from __future__ import annotations

import unittest

from rbac_on_abac.models import (
    AbacRule,
    PolicyManifest,
    RolePolicy,
    TargetEntitlement,
    UserRecord,
)
from rbac_on_abac.reconciler import InMemoryDirectory, RbacReconciler


class TestRbacReconciler(unittest.TestCase):
    def _build_fixture(self) -> tuple[PolicyManifest, InMemoryDirectory]:
        shared_target = TargetEntitlement("SG_Analytics", "t-shared", "security_group", "additive")
        strict_target = TargetEntitlement("SG_APM", "t-strict", "security_group", "strict")
        dl_target = TargetEntitlement("emea-sdr@contoso.com", "t-dl", "distribution_list", "strict")

        manifest = PolicyManifest(
            version="1.0",
            tenant_domain="contoso.com",
            roles=(
                RolePolicy(
                    name="DSG_Eng",
                    role_object_id="r-eng",
                    description="Eng",
                    abac_rule=AbacRule(departments=("Engineering",)),
                    targets=(shared_target, strict_target),
                ),
                RolePolicy(
                    name="DSG_Data",
                    role_object_id="r-data",
                    description="Data",
                    abac_rule=AbacRule(departments=("Data",)),
                    targets=(shared_target,),
                ),
                RolePolicy(
                    name="DSG_SDR_EMEA",
                    role_object_id="r-sdr",
                    description="EMEA SDR",
                    abac_rule=AbacRule(departments=("SDR",), countries=("SE",)),
                    targets=(dl_target,),
                ),
            ),
        )
        users = [
            UserRecord("u-eng", "eng@contoso.com", "Eng", "E1", "Engineering", "US"),
            UserRecord("u-data", "data@contoso.com", "Data", "E2", "Data", "US"),
            UserRecord("u-sdr", "sdr@contoso.com", "SDR", "E3", "SDR", "SE"),
            UserRecord("u-shadow", "shadow@contoso.com", "Shadow", None, "Engineering", "US"),
            UserRecord("u-fin", "fin@contoso.com", "Fin", "E5", "Finance", "US"),
        ]
        initial = {
            # Both u-eng and u-data are legitimate via union; u-fin is unmanaged drift!
            "t-shared": {"u-eng", "u-data", "u-fin"},
            # u-shadow has no EmployeeId -> must be revoked on strict target!
            "t-strict": {"u-shadow"},
            "t-dl": {"u-fin"},
        }
        return manifest, InMemoryDirectory(manifest, users, initial)

    def test_multi_role_union_prevents_false_unmanaged_drift(self) -> None:
        manifest, directory = self._build_fixture()
        report = RbacReconciler(manifest, directory).reconcile(apply_changes=False)
        by_name = {d.target.name: d for d in report.target_diffs}

        # u-data must NOT be flagged as unmanaged on SG_Analytics because DSG_Data governs it too.
        analytics = by_name["SG_Analytics"]
        self.assertEqual(analytics.governing_roles, ("DSG_Data", "DSG_Eng"))
        self.assertEqual(analytics.unmanaged_member_ids, ("u-fin",))
        self.assertEqual(analytics.revocations_to_remove, ())  # additive mode never revokes

        # Strict target flags u-shadow for revocation and u-eng for grant.
        apm = by_name["SG_APM"]
        self.assertEqual(apm.grants_to_add, ("u-eng",))
        self.assertEqual(apm.revocations_to_remove, ("u-shadow",))

        # Dry run must not mutate directory memberships.
        self.assertEqual(directory.target_memberships["t-strict"], {"u-shadow"})

    def test_apply_converges_strict_targets_and_retains_additive_drift(self) -> None:
        manifest, directory = self._build_fixture()
        reconciler = RbacReconciler(manifest, directory)

        applied = reconciler.reconcile(apply_changes=True)
        self.assertFalse(applied.dry_run)
        self.assertEqual(directory.target_memberships["t-strict"], {"u-eng"})
        self.assertEqual(directory.target_memberships["t-dl"], {"u-sdr"})
        # Additive target retains u-fin for manual review.
        self.assertEqual(directory.target_memberships["t-shared"], {"u-eng", "u-data", "u-fin"})

        # Second pass must be idempotent (0 grants, 0 strict revocations).
        verify = reconciler.reconcile(apply_changes=False)
        self.assertEqual(verify.total_grants, 0)
        self.assertEqual(verify.total_revocations, 0)
        self.assertEqual(verify.total_unmanaged, 1)


if __name__ == "__main__":
    unittest.main()
