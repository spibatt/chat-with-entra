"""test_security_defaults.py - tests the Security Defaults baseline logic with FAKE data.

No Graph calls: evaluate_baseline() is pure logic, so we feed it policies we wrote
ourselves and check the verdict AND which baseline protections are gaps.
Run from ~/chatwithentra with the venv active:  python test_security_defaults.py
"""
from entra_agent import evaluate_baseline


def policy(name, state="enabled", include_users=("All",), grant=("mfa",), apps=("All",)):
    """A fake CA policy in Graph format."""
    return {
        "displayName": name,
        "state": state,
        "conditions": {
            "users": {"includeUsers": list(include_users), "includeGroups": [],
                      "includeRoles": [], "excludeUsers": [], "excludeGroups": [],
                      "excludeRoles": []},
            "applications": {"includeApplications": list(apps)},
            "clientAppTypes": ["all"],
        },
        "grantControls": {"builtInControls": list(grant), "operator": "OR"},
    }


def check(label, result, verdict, gaps=None):
    assert result["verdict"] == verdict, f"{label}: got {result['verdict']}, expected {verdict}"
    if gaps is not None:
        assert result["gaps"] == gaps, f"{label}: gaps = {result['gaps']}"
    print(f"PASS  {label}: {result['verdict']}  gaps={result['gaps']}")


ALL_GAPS = ["MFA for admins", "Block legacy authentication", "MFA for all users, all apps"]

# Case 1: Security Defaults on -> nothing else matters, no finding
r = evaluate_baseline(True, [], None, None)
check("1  SD enabled", r, "ENABLED", [])
assert r["severity"] is None and r["remediation_keys"] == []

# Case 2: SD off and only report-only policies -> nobody is protected
r = evaluate_baseline(False, [policy("Admin MFA", state="enabledForReportingButNotEnforced")],
                      ["NOT PROTECTED"], "NOT BLOCKED")
check("2  SD off, only report-only CA", r, "NO BASELINE")
assert r["severity"] == "Critical"

# Case 3: the Pearson pattern: one enabled policy for ONE test user, admins not
# protected, legacy auth not blocked -> all three protections are gaps
pearson = [policy("L1-Phishing-Resistant-MFA", include_users=("id-test-user",),
                  apps=("Office365",)),
           policy("Admin MFA", state="enabledForReportingButNotEnforced")]
r = evaluate_baseline(False, pearson, ["NOT PROTECTED"] * 6, "NOT BLOCKED")
check("3  Pearson pattern", r, "GAPS", ALL_GAPS)
assert r["severity"] == "High" and r["remediation_keys"] == ["security_defaults_not_replaced"]

# Case 4: everything rebuilt with CA -> SD off is correct, no finding
good = [policy("MFA all users"), policy("Block legacy", grant=("block",))]
r = evaluate_baseline(False, good, ["PROTECTED", "PROTECTED"], "BLOCKED")
check("4  fully replaced by CA", r, "REPLACED BY CA", [])
assert r["severity"] is None

# Case 5: a failed sub-check is 'unknown' and counts as a gap, never as covered
r = evaluate_baseline(False, good, None, "BLOCKED")
check("5  admin check failed", r, "GAPS", ["MFA for admins"])
assert r["baseline"][0]["status"] == "unknown"

# Case 6: one admin PARTIAL is enough to make admin MFA a gap
r = evaluate_baseline(False, good, ["PROTECTED", "PARTIAL"], "BLOCKED")
check("6  one admin partial", r, "GAPS", ["MFA for admins"])

print("\nAll tests passed.")

