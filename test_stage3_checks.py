"""test_stage3_checks.py - offline tests for the MFA registration, Global Admin count
and app-owner escalation logic (pure functions, FAKE data, no Graph calls).
Run from ~/chatwithentra with the venv active:  python test_stage3_checks.py
"""
from entra_agent import (evaluate_app_owners, evaluate_global_admin_count,
                         evaluate_mfa_registration)

# --- MFA registration ---------------------------------------------------------
users = [
    {"userPrincipalName": "mod@lab", "isAdmin": True, "isMfaRegistered": True},
    {"userPrincipalName": "allan@lab", "isAdmin": True, "isMfaRegistered": False},
    {"userPrincipalName": "user@lab", "isAdmin": False, "isMfaRegistered": False},
]
r = evaluate_mfa_registration(users)
assert r["missing"] == ["allan@lab"] and r["admins_checked"] == 2, r  # non-admin ignored
assert r["severity"] == "Critical" and r["remediation_keys"] == ["admin_mfa_not_registered"]
assert evaluate_mfa_registration(users[:1])["verdict"] == "ALL REGISTERED"
print("PASS  1  MFA registration: only admins, Critical when one is missing")

# --- Global Admin count ---------------------------------------------------------
def holders(n_users, n_sps=0):
    return ([{"type": "user", "upn_or_appId": f"u{i}@lab"} for i in range(n_users)] +
            [{"type": "servicePrincipal", "upn_or_appId": f"app{i}"} for i in range(n_sps)])


assert evaluate_global_admin_count(holders(6, 2))["verdict"] == "TOO MANY"  # Pearson: 6 users
assert evaluate_global_admin_count(holders(6))["human_global_admins"] == 6
assert evaluate_global_admin_count(holders(4))["verdict"] == "OK"
assert evaluate_global_admin_count(holders(5))["severity"] == "High"
r = evaluate_global_admin_count(holders(1, 3))  # SPs do not count as humans
assert r["verdict"] == "TOO FEW" and r["severity"] == "Medium", r
print("PASS  2  GA count: >4 High, <2 Medium, SPs not counted")

# --- App owner escalation -------------------------------------------------------
def user(uid, name):
    return {"@odata.type": "#microsoft.graph.user", "id": uid, "displayName": name,
            "userPrincipalName": f"{name.lower()}@lab"}


EVE, ADMIN = user("id-eve", "Eve"), user("id-admin", "Admin")
exchange_app = {"name": "ExchangeApp", "appId": "a1", "owner": "this tenant",
                "severity": "High", "roles": [{"role": "Exchange Administrator"}],
                "graph_permissions": []}

# 3: a normal user owns an app with Exchange Administrator -> escalation path
r = evaluate_app_owners(exchange_app, [(EVE, "app registration")], {})
assert len(r["escalation_paths"]) == 1 and "eve@lab" in r["escalation_paths"][0], r
assert r["remediation_keys"] == ["app_owner_escalation"] and r["action"] == "Review"
print("PASS  3  normal user owning a privileged app -> escalation path")

# 4: an owner who already holds the same role gains nothing -> no path
r = evaluate_app_owners(exchange_app, [(ADMIN, "app registration")],
                        {"id-admin": {"Exchange Administrator"}})
assert r["escalation_paths"] == [] and r["owners"][0]["holds_equal_rights"], r
print("PASS  4  owner with equal role -> no escalation path")

# 5: dangerous Graph permission: only Global Administrator counts as 'equal'
graph_app = {"name": "AutomationApp", "appId": "a2", "owner": "this tenant",
             "severity": "Critical", "roles": [],
             "graph_permissions": [{"permission": "Application.ReadWrite.All"}]}
r = evaluate_app_owners(graph_app, [(ADMIN, "app registration")],
                        {"id-admin": {"Exchange Administrator"}})
assert len(r["escalation_paths"]) == 1, r
assert r["chain_link"] == ["Application.ReadWrite.All"], r
r = evaluate_app_owners(graph_app, [(ADMIN, "app registration")],
                        {"id-admin": {"Global Administrator"}})
assert r["escalation_paths"] == [], r
print("PASS  5  Graph permission: escalation unless owner is GA; chain link flagged")

# 6: same person owns registration AND service principal -> one owner, both 'via'
r = evaluate_app_owners(exchange_app, [(EVE, "app registration"), (EVE, "service principal")], {})
assert len(r["owners"]) == 1 and r["owners"][0]["via"] == ["app registration",
                                                         "service principal"], r
assert len(r["escalation_paths"]) == 1
print("PASS  6  duplicate ownership merged into one owner")

# 7: no owners -> no path (orphaned app is reported separately by the check)
r = evaluate_app_owners(exchange_app, [], {})
assert r["owners"] == [] and r["escalation_paths"] == [] and r["remediation_keys"] == []
print("PASS  7  no owners -> no escalation path")

print("\nAll tests passed.")
