"""Microsoft Entra ID Dynamic Membership Rule compiler, validator, and ABAC evaluator."""

from __future__ import annotations

from rbac_on_abac.models import AbacRule, UserRecord

# Microsoft Entra ID enforces a strict 3,072-character cap on Dynamic Group membershipRule strings.
ENTRA_MAX_RULE_LENGTH = 3072


class RuleLimitExceededError(ValueError):
    """Raised when a compiled Entra Dynamic Membership Rule exceeds Microsoft's 3,072-char cap."""


def _quote_entra_string(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _build_membership_clause(attribute: str, values: tuple[str, ...]) -> str:
    if len(values) == 1:
        return f"(user.{attribute} -eq {_quote_entra_string(values[0])})"
    items = ", ".join(_quote_entra_string(v) for v in values)
    return f"(user.{attribute} -in [{items}])"


def compile_entra_dynamic_rule(
    rule: AbacRule,
    *,
    max_length: int = ENTRA_MAX_RULE_LENGTH,
) -> str:
    """Compile a declarative `AbacRule` into a valid Entra ID Dynamic Security Group expression.

    Uses the `-in [...]` operator for multi-value attributes to stay compact under Entra's
    3,072-character rule limit, and raises `RuleLimitExceededError` if exceeded.
    """
    clauses: list[str] = []
    if rule.require_enabled:
        clauses.append("(user.accountEnabled -eq true)")
    if rule.require_employee_id:
        clauses.append("(user.employeeId -ne null)")
    if rule.departments:
        clauses.append(_build_membership_clause("department", rule.departments))
    if rule.countries:
        clauses.append(_build_membership_clause("country", rule.countries))
    if rule.job_titles:
        clauses.append(_build_membership_clause("jobTitle", rule.job_titles))

    if not clauses:
        raise ValueError("AbacRule must specify at least one predicate clause.")

    expression = " and ".join(clauses)
    if len(expression) > max_length:
        raise RuleLimitExceededError(
            f"Compiled Entra dynamic rule is {len(expression)} chars, exceeding "
            f"Microsoft's {max_length}-character limit. Split the role or normalize HR attributes."
        )
    return expression


def evaluate_abac_rule(user: UserRecord, rule: AbacRule) -> bool:
    """Evaluate whether a `UserRecord` satisfies a declarative `AbacRule`."""
    if rule.require_enabled and not user.account_enabled:
        return False
    if rule.require_employee_id and not (user.employee_id and user.employee_id.strip()):
        return False
    if rule.departments and user.department not in rule.departments:
        return False
    if rule.countries and user.country not in rule.countries:
        return False
    return not (rule.job_titles and user.job_title not in rule.job_titles)
