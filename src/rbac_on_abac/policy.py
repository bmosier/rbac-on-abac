"""Loader and strict validator for declarative RBAC-on-ABAC JSON policy manifests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from rbac_on_abac.models import (
    AbacRule,
    PolicyManifest,
    RolePolicy,
    SyncMode,
    TargetEntitlement,
    TargetKind,
)

VALID_TARGET_KINDS: frozenset[str] = frozenset(
    {"security_group", "mail_enabled_security_group", "distribution_list"}
)
VALID_SYNC_MODES: frozenset[str] = frozenset({"additive", "strict"})


class PolicyValidationError(ValueError):
    """Raised when a policy manifest violates schema or consistency constraints."""


def load_policy_manifest(path: str | Path) -> PolicyManifest:
    """Load and validate a `PolicyManifest` from a JSON file."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return parse_policy_manifest(raw)


def parse_policy_manifest(data: dict[str, Any]) -> PolicyManifest:
    """Parse and validate a raw manifest dictionary."""
    if not isinstance(data, dict):
        raise PolicyValidationError("Manifest root must be a JSON object.")

    version = str(data.get("version") or "").strip()
    tenant_domain = str(data.get("tenantDomain") or "").strip().lower()
    raw_roles = data.get("roles")

    if not version:
        raise PolicyValidationError("Manifest missing required 'version'.")
    if not tenant_domain:
        raise PolicyValidationError("Manifest missing required 'tenantDomain'.")
    if not isinstance(raw_roles, list) or not raw_roles:
        raise PolicyValidationError("Manifest 'roles' must be a non-empty list.")

    seen_role_names: set[str] = set()
    seen_role_ids: set[str] = set()
    target_definitions: dict[str, TargetEntitlement] = {}
    parsed_roles: list[RolePolicy] = []

    for idx, role_raw in enumerate(raw_roles):
        if not isinstance(role_raw, dict):
            raise PolicyValidationError(f"Role at index {idx} must be an object.")

        name = str(role_raw.get("name") or "").strip()
        role_id = str(role_raw.get("roleObjectId") or "").strip()
        description = str(role_raw.get("description") or "").strip()
        if not name or not role_id:
            raise PolicyValidationError(f"Role at index {idx} missing 'name' or 'roleObjectId'.")
        if name in seen_role_names:
            raise PolicyValidationError(f"Duplicate role name: '{name}'.")
        if role_id in seen_role_ids:
            raise PolicyValidationError(f"Duplicate roleObjectId: '{role_id}'.")
        seen_role_names.add(name)
        seen_role_ids.add(role_id)

        rule_raw = role_raw.get("abacRule") or {}
        if not isinstance(rule_raw, dict):
            raise PolicyValidationError(f"Role '{name}' abacRule must be an object.")
        abac_rule = AbacRule(
            require_enabled=bool(rule_raw.get("requireEnabled", True)),
            require_employee_id=bool(rule_raw.get("requireEmployeeId", True)),
            departments=tuple(str(d).strip() for d in rule_raw.get("departments", []) if d),
            countries=tuple(str(c).strip() for c in rule_raw.get("countries", []) if c),
            job_titles=tuple(str(t).strip() for t in rule_raw.get("jobTitles", []) if t),
        )

        raw_targets = role_raw.get("targets") or []
        if not isinstance(raw_targets, list):
            raise PolicyValidationError(f"Role '{name}' targets must be a list.")

        targets: list[TargetEntitlement] = []
        for t_raw in raw_targets:
            t_name = str(t_raw.get("name") or "").strip()
            t_id = str(t_raw.get("objectId") or "").strip()
            t_kind = str(t_raw.get("kind") or "").strip()
            t_mode = str(t_raw.get("syncMode") or "additive").strip()
            if not t_name or not t_id:
                raise PolicyValidationError(
                    f"Target in role '{name}' missing 'name' or 'objectId'."
                )
            if t_kind not in VALID_TARGET_KINDS:
                raise PolicyValidationError(f"Invalid target kind '{t_kind}' in role '{name}'.")
            if t_mode not in VALID_SYNC_MODES:
                raise PolicyValidationError(f"Invalid syncMode '{t_mode}' in role '{name}'.")

            entitlement = TargetEntitlement(
                name=t_name,
                object_id=t_id,
                kind=t_kind,  # type: ignore[arg-type]
                sync_mode=t_mode,  # type: ignore[arg-type]
            )
            # Ensure shared targets referenced by multiple roles agree on kind & syncMode.
            prior = target_definitions.get(t_id)
            if prior is not None and (
                prior.kind != entitlement.kind or prior.sync_mode != entitlement.sync_mode
            ):
                raise PolicyValidationError(
                    f"Conflicting definition for shared target '{t_id}' across roles."
                )
            target_definitions[t_id] = entitlement
            targets.append(entitlement)

        parsed_roles.append(
            RolePolicy(
                name=name,
                role_object_id=role_id,
                description=description,
                abac_rule=abac_rule,
                targets=tuple(targets),
            )
        )

    return PolicyManifest(
        version=version,
        tenant_domain=tenant_domain,
        roles=tuple(parsed_roles),
    )
