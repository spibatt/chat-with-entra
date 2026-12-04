"""test_privileged_groups.py - tests the privileged-group logic with FAKE Graph data.

No Graph calls: evaluate_privileged_group() is pure logic, so we feed it a group,
members and owners we wrote ourselves and check severity and escalation paths.
Run from ~/chatwithentra with the venv active:  python test_privileged_groups.py
"""
from entra_agent import evaluate_privileged_group

GROUP = {"id": "id-grp", "displayName": "Tier0-Admins", "isAssignableToRole": True}


def user(uid, name):
    return {"@odata.type": "#microsoft.graph.user", "id": uid, "displayName": name,
            "userPrincipalName": f"{name.lower()}@lab.example"}


ALICE, BOB, EVE = user("id-alice", "Alice"), user("id-bob", "Bob"), user("id-eve", "Eve")

# Case 1: the EntraGoat-style path: Eve owns the GA group but is not a member
r = evaluate_privileged_group(GROUP, ["Global Administrator"], [ALICE], [EVE])
assert r["severity"] == "Critical", r
assert len(r["escalation_paths"]) == 1 and "Eve" in r["escalation_paths"][0], r
assert r["owners"][0]["is_member"] is False
print("PASS  1  owner not member -> escalation path, Critical")

# Case 2: owner who is already a member holds the role anyway -> no NEW path
r = evaluate_privileged_group(GROUP, ["Global Administrator"], [ALICE, BOB], [BOB])
assert r["escalation_paths"] == [] and r["owners"][0]["is_member"] is True, r
print("PASS  2  owner already member -> no escalation path")

# Case 3: no owners -> members are still listed as hidden role holders
r = evaluate_privileged_group(GROUP, ["Global Administrator"], [ALICE, BOB], [])
assert r["member_count"] == 2 and [m["upn"] for m in r["members"]] == \
    ["alice@lab.example", "bob@lab.example"], r
assert r["remediation_keys"] == ["privileged_group"] and r["action"] == "Review"
print("PASS  3  members listed as role holders, action Review")

# Case 4: severity follows the most severe role; unlisted roles are Medium
r = evaluate_privileged_group(GROUP, ["Exchange Administrator"], [], [])
assert r["severity"] == "High", r
r = evaluate_privileged_group(GROUP, ["Message Center Reader"], [], [])
assert r["severity"] == "Medium", r
r = evaluate_privileged_group(GROUP, ["Exchange Administrator", "Privileged Role Administrator"], [], [])
assert r["severity"] == "Critical", r
print("PASS  4  severity from PRIVILEGED_ROLES (High / Medium / Critical)")

# Case 5: a service principal member keeps its type (non-human identities count too)
sp = {"@odata.type": "#microsoft.graph.servicePrincipal", "id": "id-sp", "displayName": "SyncApp"}
r = evaluate_privileged_group(GROUP, ["Global Administrator"], [sp], [])
assert r["members"][0]["type"] == "servicePrincipal", r
print("PASS  5  service principal member typed correctly")

print("\nAll tests passed.")
