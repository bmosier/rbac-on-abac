"""Tests for Entra ID Dynamic Membership Rule compilation and 3,072-char enforcement."""

from __future__ import annotations

import unittest

from rbac_on_abac.models import AbacRule, UserRecord
from rbac_on_abac.rule_compiler import (
    ENTRA_MAX_RULE_LENGTH,
    RuleLimitExceededError,
    compile_entra_dynamic_rule,
    evaluate_abac_rule,
)


class TestRuleCompiler(unittest.TestCase):
    def test_compiles_single_and_multi_value_clauses(self) -> None:
        rule = AbacRule(
            require_enabled=True,
            require_employee_id=True,
            departments=("Platform Engineering", "Data Services"),
            countries=("US",),
        )
        expr = compile_entra_dynamic_rule(rule)
        self.assertEqual(
            expr,
            '(user.accountEnabled -eq true) and (user.employeeId -ne null) and '
            '(user.department -in ["Platform Engineering", "Data Services"]) and '
            '(user.country -eq "US")',
        )
        self.assertLessEqual(len(expr), ENTRA_MAX_RULE_LENGTH)

    def test_enforces_entra_3072_character_limit(self) -> None:
        huge_depts = tuple(f"Department_Number_{i:04d}" for i in range(250))
        rule = AbacRule(departments=huge_depts)
        with self.assertRaises(RuleLimitExceededError):
            compile_entra_dynamic_rule(rule)

    def test_abac_evaluator_checks_enabled_employee_id_and_attributes(self) -> None:
        rule = AbacRule(
            require_enabled=True,
            require_employee_id=True,
            departments=("Sales Development",),
            countries=("SE", "DE"),
        )
        matching = UserRecord("u1", "a@contoso.com", "A", "EMP-1", "Sales Development", "SE", True)
        disabled = UserRecord(
            "u2",
            "b@contoso.com",
            "B",
            "EMP-2",
            "Sales Development",
            "SE",
            account_enabled=False,
        )
        no_empid = UserRecord("u3", "c@contoso.com", "C", None, "Sales Development", "SE")
        wrong_country = UserRecord("u4", "d@contoso.com", "D", "EMP-4", "Sales Development", "US")

        self.assertTrue(evaluate_abac_rule(matching, rule))
        self.assertFalse(evaluate_abac_rule(disabled, rule))
        self.assertFalse(evaluate_abac_rule(no_empid, rule))
        self.assertFalse(evaluate_abac_rule(wrong_country, rule))


if __name__ == "__main__":
    unittest.main()
