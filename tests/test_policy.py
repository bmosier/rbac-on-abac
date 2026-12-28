"""Tests for declarative RBAC-on-ABAC policy loading and validation."""

from __future__ import annotations

import unittest
from pathlib import Path

from rbac_on_abac.policy import (
    PolicyValidationError,
    load_policy_manifest,
    parse_policy_manifest,
)

MANIFEST_PATH = Path(__file__).resolve().parents[1] / "policies" / "roles.example.json"


class TestPolicyManifest(unittest.TestCase):
    def test_example_manifest_loads_cleanly(self) -> None:
        manifest = load_policy_manifest(MANIFEST_PATH)
        self.assertEqual(manifest.version, "1.0")
        self.assertEqual(manifest.tenant_domain, "contoso.com")
        self.assertEqual(len(manifest.roles), 6)

    def test_rejects_duplicate_role_names(self) -> None:
        raw = {
            "version": "1.0",
            "tenantDomain": "contoso.com",
            "roles": [
                {"name": "DSG_A", "roleObjectId": "r1", "abacRule": {}, "targets": []},
                {"name": "DSG_A", "roleObjectId": "r2", "abacRule": {}, "targets": []},
            ],
        }
        with self.assertRaises(PolicyValidationError):
            parse_policy_manifest(raw)

    def test_rejects_conflicting_shared_target_sync_modes(self) -> None:
        raw = {
            "version": "1.0",
            "tenantDomain": "contoso.com",
            "roles": [
                {
                    "name": "DSG_A",
                    "roleObjectId": "r1",
                    "abacRule": {},
                    "targets": [
                        {
                            "name": "SG_Shared",
                            "objectId": "t1",
                            "kind": "security_group",
                            "syncMode": "strict",
                        }
                    ],
                },
                {
                    "name": "DSG_B",
                    "roleObjectId": "r2",
                    "abacRule": {},
                    "targets": [
                        {
                            "name": "SG_Shared",
                            "objectId": "t1",
                            "kind": "security_group",
                            "syncMode": "additive",
                        }
                    ],
                },
            ],
        }
        with self.assertRaises(PolicyValidationError):
            parse_policy_manifest(raw)


if __name__ == "__main__":
    unittest.main()
