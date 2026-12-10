"""test_privileged_groups_sp.py - closes the S3 open item.

S3 left open: "whether check_privileged_groups surfaces SP members is UNTESTED." Scenario 4
proves a role-assignable group CAN have a service-principal member, so this mocks exactly
that tenant and checks the WRAPPER (check_privileged_groups, not just the pure function)
reports the SP as a member / hidden role holder.
Run from ~/chatwithentra with the venv active:  python test_privileged_groups_sp.py
"""
import entra_agent as ea

GA = "62e90394-69f5-4237-9190-012177145e10"
GROUP_ID, SP_ID = "id-ga-group", "id-sp-member"


def fake_tenant(path):
    base = path.split("?")[0]
    if base == "/roleManagement/directory/roleDefinitions":
        return {"value": [{"id": GA, "displayName": "Global Administrator"}]}
    if base == "/roleManagement/directory/roleAssignments":
        return {"value": [{"principalId": GROUP_ID, "roleDefinitionId": GA}]}
    if base == f"/groups/{GROUP_ID}":
        return {"value": [{"id": GROUP_ID, "displayName": "Global Infrastructure Team",
                           "isAssignableToRole": True}]}
    if base == f"/groups/{GROUP_ID}/members":
        return {"value": [{"@odata.type": "#microsoft.graph.servicePrincipal",
                           "id": SP_ID, "displayName": "Infrastructure Monitoring Tool"}]}
    if base == f"/groups/{GROUP_ID}/owners":
        return {"value": []}
    raise AssertionError(f"no fake answer for {path}")


ea._graph_fetch = fake_tenant
ea._SNAPSHOT.update(mode="live", responses={})

r = ea.check_privileged_groups()
assert "error" not in r, r
grp = r["findings"][0]
assert grp["role_assignable"] is True, grp
members = grp["members"]
assert grp["member_count"] == 1 and members[0]["type"] == "servicePrincipal", members
assert members[0]["name"] == "Infrastructure Monitoring Tool", members
print("PASS  check_privileged_groups surfaces a service-principal member of a "
      "role-assignable group (S3 open item closed)")

print("\nAll tests passed.")
