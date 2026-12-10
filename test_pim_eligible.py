"""test_pim_eligible.py - tests the PIM-eligible logic with FAKE data (no Graph calls).

evaluate_pim_eligible() is pure logic: feed it resolved eligible assignments and check
which get flagged, their severity, and the group-inherited note. The wrapper test at the
bottom uses a fake tenant to confirm check_pim_eligible resolves a GROUP principal and
surfaces the S4 pattern (group eligible for Application Administrator).
Run from ~/chatwithentra with the venv active:  python test_pim_eligible.py
"""
from types import SimpleNamespace

import entra_agent as ea
from entra_agent import evaluate_pim_eligible


def item(role, ptype="user", name="woody", scope="/"):
    return {"principal_type": ptype, "principal_name": name, "principal_id": "id-" + name,
            "role": role, "directoryScopeId": scope}


# --- pure function -------------------------------------------------------------
# Case 1: the S4 pattern - a GROUP eligible for Application Administrator (Critical)
r = evaluate_pim_eligible([item("Application Administrator", "group", "Application Operations Team")])
assert len(r) == 1 and r[0]["severity"] == "Critical", r
assert r[0]["via_group"] is True and "member" in r[0]["why_now"], r
assert r[0]["remediation_keys"] == ["pim_eligible_privileged_role"]
print("PASS  1  group eligible for App Admin -> Critical, group-inherited note")

# Case 2: a non-privileged eligible role is ignored (e.g. Message Center Reader)
assert evaluate_pim_eligible([item("Message Center Reader")]) == []
print("PASS  2  non-privileged eligible role -> not flagged")

# Case 3: direct (non-group) user eligible for a High role
r = evaluate_pim_eligible([item("User Administrator", "user", "eve")])
assert r[0]["severity"] == "High" and r[0]["via_group"] is False, r
assert "at any time" in r[0]["why_now"]
print("PASS  3  user eligible for User Admin -> High, direct note")

# Case 4: a service principal eligible for a Critical role is flagged (non-human)
r = evaluate_pim_eligible([item("Privileged Role Administrator", "servicePrincipal", "SyncApp")])
assert r[0]["severity"] == "Critical" and r[0]["principal_type"] == "servicePrincipal", r
print("PASS  4  service principal eligible for PRA -> Critical")

# Case 5: scope rendered (tenant-wide vs administrative-unit scoped)
r = evaluate_pim_eligible([item("Application Administrator", "group", "G", scope="/"),
                           item("Application Administrator", "group", "H", scope="au-123")])
assert sorted(f["scope"] for f in r) == ["au-123", "tenant-wide"], r
print("PASS  5  scope rendered (tenant-wide vs scoped)")

# Case 6: ordering - Critical before High
r = evaluate_pim_eligible([item("User Administrator", "user", "eve"),
                           item("Global Administrator", "group", "GA-Group")])
assert [f["severity"] for f in r] == ["Critical", "High"], r
print("PASS  6  findings sorted Critical-first")

# --- wrapper (fake tenant): group principal is resolved + surfaced -------------
GROUP_ID, APP_ADMIN = "id-appops", "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3"


def fake_tenant(path):
    base = path.split("?")[0]
    if base == "/roleManagement/directory/roleDefinitions":
        return {"value": [{"id": APP_ADMIN, "displayName": "Application Administrator"}]}
    if base == "/roleManagement/directory/roleEligibilityScheduleInstances":
        return {"value": [{"principalId": GROUP_ID, "roleDefinitionId": APP_ADMIN,
                           "directoryScopeId": "/", "memberType": "Direct"}]}
    if base in (f"/users/{GROUP_ID}", f"/servicePrincipals/{GROUP_ID}"):
        return {"error": f"HTTP 404 on {base}: not found"}  # it's a group, not these
    if base == f"/groups/{GROUP_ID}":
        return {"value": [{"displayName": "Application Operations Team"}]}
    raise AssertionError(f"no fake answer for {path}")


ea._graph_fetch = fake_tenant
ea._SNAPSHOT.update(mode="live", responses={})
res = ea.check_pim_eligible()
assert "error" not in res, res
assert res["flagged"] == 1 and res["eligible_total"] == 1, res
f = res["findings"][0]
assert f["principal_type"] == "group" and f["principal"] == "Application Operations Team", f
assert f["role"] == "Application Administrator" and f["severity"] == "Critical", f
assert "pim_eligible_privileged_role" in res["remediation"]
print("PASS  7  wrapper: group resolved + surfaced as eligible for App Admin (Critical)")

print("\nAll tests passed.")
