"""Typed domain models for RBAC-on-ABAC policy definitions, directory state, and sync diffs."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

TargetKind = Literal["security_group", "mail_enabled_security_group", "distribution_list"]
SyncMode = Literal["additive", "strict"]


@dataclass(frozen=True, slots=True)
class UserRecord:
    """Entra ID directory user with HRIS-synced ABAC attributes."""

    object_id: str
    user_principal_name: str
    display_name: str
    employee_id: str | None = None
    department: str | None = None
    country: str | None = None
    job_title: str | None = None
    account_enabled: bool = True


@dataclass(frozen=True, slots=True)
class AbacRule:
    """Declarative attribute-based membership rule compiled into an Entra Dynamic Group rule."""

    require_enabled: bool = True
    require_employee_id: bool = True
    departments: tuple[str, ...] = ()
    countries: tuple[str, ...] = ()
    job_titles: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class TargetEntitlement:
    """Downstream Security Group, Mail-Enabled Security Group, or Exchange Distribution List."""

    name: str
    object_id: str
    kind: TargetKind
    sync_mode: SyncMode = "additive"


@dataclass(frozen=True, slots=True)
class RolePolicy:
    """Dynamic Security Group (ABAC Role) mapped to downstream RBAC target entitlements."""

    name: str
    role_object_id: str
    description: str
    abac_rule: AbacRule
    targets: tuple[TargetEntitlement, ...]


@dataclass(frozen=True, slots=True)
class PolicyManifest:
    """Top-level declarative RBAC-on-ABAC policy manifest."""

    version: str
    tenant_domain: str
    roles: tuple[RolePolicy, ...]


@dataclass(frozen=True, slots=True)
class TargetDiff:
    """Reconciliation result for a single downstream entitlement target."""

    target: TargetEntitlement
    governing_roles: tuple[str, ...]
    expected_member_ids: tuple[str, ...]
    current_member_ids: tuple[str, ...]
    grants_to_add: tuple[str, ...]
    unmanaged_member_ids: tuple[str, ...]
    revocations_to_remove: tuple[str, ...]
    applied: bool = False


@dataclass(slots=True)
class SyncReport:
    """Full tenant reconciliation and drift audit report."""

    generated_at: str
    dry_run: bool
    role_member_counts: dict[str, int] = field(default_factory=dict)
    target_diffs: list[TargetDiff] = field(default_factory=list)

    @property
    def total_grants(self) -> int:
        return sum(len(d.grants_to_add) for d in self.target_diffs)

    @property
    def total_revocations(self) -> int:
        return sum(len(d.revocations_to_remove) for d in self.target_diffs)

    @property
    def total_unmanaged(self) -> int:
        return sum(len(d.unmanaged_member_ids) for d in self.target_diffs)
