"""test_report.py - offline end-to-end test of the audit report (task 7).

A FAKE tenant (Pearson-like) answers the Graph calls; a FAKE model answers the
explanation request. Nothing leaves your machine, nothing is written into your
project: snapshot and report go to a temporary folder that is deleted afterwards.
Run from ~/chatwithentra with the venv active:  python test_report.py
"""
import json
import os
import tempfile
from types import SimpleNamespace

import entra_agent as ea

GA, EXA = "62e90394-69f5-4237-9190-012177145e10", "29232cdf-9323-42fd-ade2-1d097af3e4de"
GRAPH_SP = "id-graph-sp"
USERS = {"u-mod": "mod@lab", "u-allan": "allan@lab", "u-eve": "eve@lab"}
SPS = {"sp-ex": ("ExchangeApp", "app-ex", "TENANT"),
       "sp-ext": ("VendorApp", "app-ext", "vendor-tenant"),
       GRAPH_SP: ("Microsoft Graph", ea.GRAPH_APP_ID, ea.MICROSOFT_TENANT_ID)}
ASSIGNMENTS = [("u-mod", GA), ("u-allan", GA), ("sp-ext", GA), ("sp-ex", EXA)]
CALLS = []


def not_found(path):
    return {"error": f"HTTP 404 on {path.split('?')[0]}: not found"}


def fake_tenant(path):
    """Answers like Graph would for the paths the checks use."""
    CALLS.append(path)
    base = path.split("?")[0]
    if base == "/roleManagement/directory/roleDefinitions":
        defs = [{"id": GA, "displayName": "Global Administrator"},
                {"id": EXA, "displayName": "Exchange Administrator"}]
        if "displayName eq 'Global Administrator'" in path:
            defs = defs[:1]
        return {"value": defs}
    if base == "/roleManagement/directory/roleAssignments":
        rows = ASSIGNMENTS
        if f"roleDefinitionId eq '{GA}'" in path:
            rows = [a for a in rows if a[1] == GA]
        return {"value": [{"principalId": p, "roleDefinitionId": r, "directoryScopeId": "/"}
                          for p, r in rows]}
    if base.startswith("/users/"):
        uid = base.split("/")[2]
        return ({"value": [{"displayName": uid, "userPrincipalName": USERS[uid]}]}
                if uid in USERS else not_found(path))
    if base.startswith("/groups/"):
        return not_found(path)  # no groups hold roles in this tenant
    if base == f"/servicePrincipals(appId='{ea.GRAPH_APP_ID}')":
        return {"value": [{"id": GRAPH_SP, "appRoles": [
            {"id": "perm-rm", "value": "RoleManagement.ReadWrite.Directory"}]}]}
    if base == f"/servicePrincipals/{GRAPH_SP}/appRoleAssignedTo":
        return {"value": [{"principalId": "sp-ext", "principalType": "ServicePrincipal",
                           "appRoleId": "perm-rm"}]}
    if base.startswith("/servicePrincipals/") and base.endswith("/owners"):
        return {"value": []}
    if base.startswith("/servicePrincipals/"):
        sid = base.split("/")[2]
        if sid not in SPS:
            return not_found(path)
        name, app_id, org = SPS[sid]
        org = os.environ["PEARSON_TENANT_ID"] if org == "TENANT" else org
        return {"value": [{"id": sid, "displayName": name, "appId": app_id,
                           "appOwnerOrganizationId": org}]}
    if base == "/applications(appId='app-ex')/owners":
        return {"value": [{"@odata.type": "#microsoft.graph.user", "id": "u-eve",
                           "displayName": "Eve", "userPrincipalName": "eve@lab"}]}
    if base == "/applications(appId='app-ex')":
        return {"value": [{"passwordCredentials": [{"endDateTime": "2027-03-03T00:00:00Z"}],
                           "keyCredentials": []}]}
    if base == "/identity/conditionalAccess/policies":
        return {"value": [{
            "displayName": "Require MFA for admins",
            "state": "enabledForReportingButNotEnforced",
            "conditions": {"users": {"includeUsers": [], "includeGroups": [],
                                     "includeRoles": [GA], "excludeUsers": ["u-mod"],
                                     "excludeGroups": [], "excludeRoles": []},
                           "applications": {"includeApplications": ["All"]},
                           "clientAppTypes": ["all"]},
            "grantControls": {"builtInControls": ["mfa"], "operator": "OR"}}]}
    if base == "/policies/identitySecurityDefaultsEnforcementPolicy":
        return {"value": [{"isEnabled": False}]}
    if base == "/reports/authenticationMethods/userRegistrationDetails":
        return {"value": [
            {"userPrincipalName": "mod@lab", "isAdmin": True, "isMfaRegistered": True},
            {"userPrincipalName": "allan@lab", "isAdmin": True, "isMfaRegistered": False},
            {"userPrincipalName": "eve@lab", "isAdmin": False, "isMfaRegistered": False}]}
    raise AssertionError(f"fake tenant has no answer for {path}")


def fake_model(**kwargs):
    """Answers like the model, but skips one ID and invents one (code must notice)."""
    ids = [f["id"] for f in json.loads(kwargs["input"])]
    items = [{"id": i, "text": f"Explanation for {i}."} for i in ids[1:]]
    items.append({"id": "F-999", "text": "Invented finding."})
    return SimpleNamespace(output_text=json.dumps({"summary": "Fake summary.",
                                                    "explanations": items}))


ea._graph_fetch = fake_tenant
ea.client = SimpleNamespace(responses=SimpleNamespace(create=fake_model))

with tempfile.TemporaryDirectory() as tmp:
    ea.SNAPSHOT_DIR = os.path.join(tmp, "snapshots")
    ea.REPORT_DIR = os.path.join(tmp, "reports")

    # 1. One collection step; repeated URLs are fetched only once
    snap = ea.collect_snapshot()
    data = json.load(open(snap))
    assert len(CALLS) == len(set(CALLS)) == data["graph_urls"], "a URL was fetched twice"
    assert oct(os.stat(snap).st_mode)[-3:] == "600", "snapshot must be chmod 600"
    print(f"PASS  1  snapshot: {data['graph_urls']} Graph URLs, each fetched once, chmod 600")

    # 2. Replay makes NO Graph calls and gives the same findings twice (idempotent)
    n = len(CALLS)
    _, res1 = ea.run_checks_on_snapshot(snap)
    _, res2 = ea.run_checks_on_snapshot(snap)
    assert len(CALLS) == n, "replay must not call Graph"
    f1, f2 = ea.build_findings(res1), ea.build_findings(res2)
    assert f1 == f2
    print(f"PASS  2  replay: 0 Graph calls, identical findings on re-run ({len(f1)} findings)")

    # 3. Code decides IDs, order and severity; F-001 before F-002 (depends_on)
    titles = {f["id"]: f["title"] for f in f1}
    assert "no MFA method registered" in titles["F-001"], titles
    assert "not protected" in titles["F-002"], titles
    sev = [f["severity"] for f in f1]
    assert sev == sorted(sev, key=ea.SEVERITY_ORDER.get), sev
    checks = {f["check"] for f in f1}
    for c in ("check_legacy_auth_blocked", "check_security_defaults",
              "check_app_owner_escalation", "check_privileged_service_principals"):
        assert c in checks, f"{c} missing from findings"
    assert "check_global_admin_count" not in checks  # 2 humans = OK
    print("PASS  3  IDs/order/severity from code; F-001 registration before F-002")

    # 4. Full report: code catches the model's missing and invented IDs
    path = ea.generate_report(snap)
    md = open(path).read()
    for f in f1:
        assert f"### {f['id']}:" in md, f"{f['id']} missing from report"
    assert "AI explanation missing for F-001" in md and "unknown finding ID 'F-999'" in md
    assert "Invented finding" not in md
    assert f"**Data collected:** {data['collected_at']}" in md
    assert "Verify each admin's identity" in md  # fix steps come from REMEDIATION
    print("PASS  4  report: every ID present, model's gaps flagged, invented ID dropped")

    # 5. Fail closed: a URL missing from the snapshot -> 'Check could not run'
    del data["responses"]["/policies/identitySecurityDefaultsEnforcementPolicy?$select=isEnabled"]
    broken = os.path.join(tmp, "snapshots", "broken.json")
    json.dump(data, open(broken, "w"))
    _, res = ea.run_checks_on_snapshot(broken)
    rows = [f for f in ea.build_findings(res) if f["check"] == "check_security_defaults"]
    assert rows[0]["severity"] == "Unknown" and rows[0]["action"] == "Investigate", rows
    print("PASS  5  missing snapshot data -> 'Unknown / Investigate' row, not a pass")

print("\nAll tests passed.")
