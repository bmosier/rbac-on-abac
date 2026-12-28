"""Set-based RBAC-on-ABAC reconciliation engine with multi-role union drift detection."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Protocol

from rbac_on_abac.models import (
    PolicyManifest,
    SyncReport,
    TargetDiff,
    TargetEntitlement,
    UserRecord,
)
from rbac_on_abac.rule_compiler import evaluate_abac_rule


class DirectoryAdapter(Protocol):
    """Abstraction over Entra ID (Graph) + Exchange Online directory membership operations."""

    def get_role_members(self, role_object_id: str) -> set[str]:
        """Return ObjectIds of users currently in the ABAC Dynamic Security Group."""
        ...

    def get_target_members(self, target: TargetEntitlement) -> set[str]:
        """Return ObjectIds of users currently assigned to a target group or distribution list."""
        ...

    def add_target_member(self, target: TargetEntitlement, user_object_id: str) -> None:
        """Grant membership in the target Security Group or Distribution List."""
        ...

    def remove_target_member(self, target: TargetEntitlement, user_object_id: str) -> None:
        """Revoke membership in the target Security Group or Distribution List."""
        ...


class InMemoryDirectory:
    """Zero-cloud directory simulator implementing Entra ABAC evaluation and target groups."""

    def __init__(
        self,
        manifest: PolicyManifest,
        users: list[UserRecord],
        initial_target_memberships: dict[str, set[str]] | None = None,
    ) -> None:
        self.manifest = manifest
        self.users: dict[str, UserRecord] = {u.object_id: u for u in users}
        self._role_by_id = {r.role_object_id: r for r in manifest.roles}
        self.target_memberships: dict[str, set[str]] = {
            t_id: set(members) for t_id, members in (initial_target_memberships or {}).items()
        }

    def get_role_members(self, role_object_id: str) -> set[str]:
        role = self._role_by_id[role_object_id]
        return {
            uid for uid, user in self.users.items() if evaluate_abac_rule(user, role.abac_rule)
        }

    def get_target_members(self, target: TargetEntitlement) -> set[str]:
        return set(self.target_memberships.get(target.object_id, set()))

    def add_target_member(self, target: TargetEntitlement, user_object_id: str) -> None:
        self.target_memberships.setdefault(target.object_id, set()).add(user_object_id)

    def remove_target_member(self, target: TargetEntitlement, user_object_id: str) -> None:
        self.target_memberships.setdefault(target.object_id, set()).discard(user_object_id)


class RbacReconciler:
    """Computes and optionally applies set-difference reconciliation across RBAC targets.

    Key correctness guarantee:
      When multiple ABAC roles grant the SAME downstream entitlement (e.g. both
      `DSG_Engineering` and `DSG_DataServices` grant `SG_Product_Analytics`), this engine
      computes the **union** of all governing roles' members before calculating unmanaged
      drift or revocations — preventing false-positive drift alerts and flapping revocations.
    """

    def __init__(self, manifest: PolicyManifest, directory: DirectoryAdapter) -> None:
        self.manifest = manifest
        self.directory = directory

    def reconcile(self, *, apply_changes: bool = False) -> SyncReport:
        """Evaluate every role & target, returning a complete `SyncReport`.

        Runs in safe dry-run mode unless `apply_changes=True`.
        Only targets configured with `sync_mode == "strict"` will ever revoke unmanaged
        members; `sync_mode == "additive"` targets still report unmanaged members as drift
        for human compliance review without removing them.
        """
        role_members: dict[str, set[str]] = {}
        role_counts: dict[str, int] = {}
        for role in self.manifest.roles:
            members = self.directory.get_role_members(role.role_object_id)
            role_members[role.name] = members
            role_counts[role.name] = len(members)

        # Group targets by object_id and union expected membership across all governing roles.
        targets_by_id: dict[str, TargetEntitlement] = {}
        governing_roles_by_target: dict[str, list[str]] = {}
        expected_by_target: dict[str, set[str]] = {}

        for role in self.manifest.roles:
            for target in role.targets:
                targets_by_id[target.object_id] = target
                governing_roles_by_target.setdefault(target.object_id, []).append(role.name)
                expected_by_target.setdefault(target.object_id, set()).update(
                    role_members[role.name]
                )

        report = SyncReport(
            generated_at=datetime.now(UTC).isoformat(),
            dry_run=not apply_changes,
            role_member_counts=role_counts,
        )

        for target_id in sorted(targets_by_id, key=lambda tid: targets_by_id[tid].name):
            target = targets_by_id[target_id]
            expected = expected_by_target[target_id]
            current = self.directory.get_target_members(target)

            grants = sorted(expected - current)
            unmanaged = sorted(current - expected)
            revocations = list(unmanaged) if target.sync_mode == "strict" else []

            if apply_changes:
                for uid in grants:
                    self.directory.add_target_member(target, uid)
                for uid in revocations:
                    self.directory.remove_target_member(target, uid)

            report.target_diffs.append(
                TargetDiff(
                    target=target,
                    governing_roles=tuple(sorted(governing_roles_by_target[target_id])),
                    expected_member_ids=tuple(sorted(expected)),
                    current_member_ids=tuple(sorted(current)),
                    grants_to_add=tuple(grants),
                    unmanaged_member_ids=tuple(unmanaged),
                    revocations_to_remove=tuple(revocations),
                    applied=apply_changes,
                )
            )

        return report
