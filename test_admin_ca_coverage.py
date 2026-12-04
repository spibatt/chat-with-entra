"""test_admin_ca_coverage.py - tests the admin CA verdict logic with FAKE policies.

No Graph calls: evaluate_admin() is pure logic, so we can feed it policies we wrote
ourselves and check that the verdict AND its evidence are right.
Run from ~/chatwithentra with the venv active:  python test_admin_ca_coverage.py
"""
from entra_agent import evaluate_admin

GA = "62e90394-69f5-4237-9190-012177145e10"  # Global Administrator role ID (same in every tenant)
MOD, ALLAN = "id-mod-admin", "id-allan"


def policy(name, state="enabled", include_roles=(GA,), exclude_users=(), exclude_roles=()):
    """A fake CA policy in Graph format: requires MFA, all apps, all client types."""
    return {
        "displayName": name,
        "state": state,
        "conditions": {
            "users": {"includeUsers": [], "includeGroups": [], "includeRoles": list(include_roles),
                      "excludeUsers": list(exclude_users), "excludeGroups": [],
                      "excludeRoles": list(exclude_roles)},
            "applications": {"includeApplications": ["All"]},
            "clientAppTypes": ["all"],
        },
        "grantControls": {"builtInControls": ["mfa"], "operator": "OR"},
    }


def check(label, result, verdict, excluded=None):
    assert result["verdict"] == verdict, f"{label}: got {result['verdict']}, expected {verdict}"
    if excluded is not None:
        assert result["excluded_by"] == excluded, f"{label}: excluded_by = {result['excluded_by']}"
    print(f"PASS  {label}: {result['verdict']}  excluded_by={result['excluded_by']}")


# Case 1 (the handoff test): enabled admin policy, MOD admin excluded by user
p1 = [policy("Require MFA for admins", exclude_users=[MOD])]
check("1a excluded admin", evaluate_admin(MOD, "mod", {GA}, p1), "NOT PROTECTED",
      [{"policy": "Require MFA for admins", "state": "enabled", "excluded_via": "user exclusion"}])
check("1b other admin", evaluate_admin(ALLAN, "allan", {GA}, p1), "PROTECTED", [])

# Case 2: excluded via a role the admin holds
p2 = [policy("Require MFA for admins", exclude_roles=[GA])]
check("2  role exclusion", evaluate_admin(ALLAN, "allan", {GA}, p2), "NOT PROTECTED",
      [{"policy": "Require MFA for admins", "state": "enabled", "excluded_via": "role exclusion"}])

# Case 3: today's real pattern: report-only policy that also excludes MOD admin
p3 = [policy("Require MFA for admins", state="enabledForReportingButNotEnforced", exclude_users=[MOD])]
r3 = evaluate_admin(ALLAN, "allan", {GA}, p3)
check("3a report-only, not excluded", r3, "NOT PROTECTED", [])
assert r3["would_apply_but_not_enforced"] == ["Require MFA for admins"], "3a: report-only list"
check("3b report-only, excluded", evaluate_admin(MOD, "mod", {GA}, p3), "NOT PROTECTED",
      [{"policy": "Require MFA for admins", "state": "enabledForReportingButNotEnforced",
        "excluded_via": "user exclusion"}])

# Case 4: excluded from one policy but covered by another enabled one
p4 = p1 + [policy("Break-glass review policy", include_roles=(), exclude_users=())]
p4[1]["conditions"]["users"]["includeUsers"] = [MOD]
r4 = evaluate_admin(MOD, "mod", {GA}, p4)
check("4  excluded + covered elsewhere", r4, "PROTECTED",
      [{"policy": "Require MFA for admins", "state": "enabled", "excluded_via": "user exclusion"}])

# Case 5: severity and remediation keys come from code
r = evaluate_admin(MOD, "mod", {GA}, p1)
assert r["severity"] == "Critical" and r["remediation_keys"] == ["admin_mfa_not_enforced", "admin_excluded"], r
r = evaluate_admin(ALLAN, "allan", {GA}, p1)
assert r["severity"] is None and r["remediation_keys"] == [], r
assert r4["remediation_keys"] == ["admin_excluded"], r4  # protected, but exclusion still needs review
print("PASS  5  severity + remediation keys")

print("\nAll tests passed.")
