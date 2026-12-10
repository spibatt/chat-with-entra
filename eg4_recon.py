"""eg4_recon.py - Stage 4 recon: who is ELIGIBLE (PIM) for a directory role?

Your Stage 1-3 tools only read ACTIVE assignments
(/roleManagement/directory/roleAssignments). PIM *eligible* assignments live at a
DIFFERENT endpoint and are invisible to them. This lists the eligible ones.

Endpoint: /roleManagement/directory/roleEligibilityScheduleInstances  (Graph v1.0)
Permission: the same role-read scope your agent already uses
(RoleManagement.Read.Directory covers this). If you get HTTP 403, the app is missing
it - grant RoleEligibilitySchedule.Read.Directory (read-only) and re-run.

Read-only: GET only, app token via client credentials (Pearson auditor app from .env).
Run from ~/chatwithentra with the venv active:  python eg4_recon.py
"""
import os
import sys

import msal
import requests
from dotenv import load_dotenv

load_dotenv()
TENANT_ID = os.environ["PEARSON_TENANT_ID"]
CLIENT_ID = os.environ["PEARSON_CLIENT_ID"]
CLIENT_SECRET = os.environ["PEARSON_CLIENT_SECRET"]

GRAPH = "https://graph.microsoft.com/v1.0"


def get_token() -> str:
    app = msal.ConfidentialClientApplication(
        CLIENT_ID,
        authority=f"https://login.microsoftonline.com/{TENANT_ID}",
        client_credential=CLIENT_SECRET,
    )
    result = app.acquire_token_for_client(scopes=["https://graph.microsoft.com/.default"])
    if "access_token" not in result:
        print("Token error:", result.get("error"), "-", result.get("error_description"))
        sys.exit(1)
    return result["access_token"]


def get_all(url: str, headers: dict):
    """GET a list endpoint, follow pages. Returns the list, or {'error': ...}."""
    items = []
    while url:
        resp = requests.get(url, headers=headers, timeout=30)
        if resp.status_code != 200:
            msg = resp.json().get("error", {}).get("message", resp.text) if resp.content else ""
            return {"error": f"HTTP {resp.status_code} on {url.split('?')[0]}: {msg}"}
        data = resp.json()
        items.extend(data.get("value", []))
        url = data.get("@odata.nextLink")
    return items


def resolve_principal(object_id: str, headers: dict):
    """(type, name) for a principal ID: user, servicePrincipal, group, or unknown."""
    for endpoint, kind in (("users", "user"), ("servicePrincipals", "servicePrincipal"),
                           ("groups", "group")):
        resp = requests.get(f"{GRAPH}/{endpoint}/{object_id}?$select=displayName",
                            headers=headers, timeout=30)
        if resp.status_code == 200:
            return kind, resp.json().get("displayName") or object_id
        if resp.status_code == 403:
            return "?", f"403 on /{endpoint}"
    return "unknown", object_id


def main() -> None:
    headers = {"Authorization": f"Bearer {get_token()}"}

    roles = get_all(f"{GRAPH}/roleManagement/directory/roleDefinitions?$select=id,displayName",
                    headers)
    if isinstance(roles, dict):
        print(roles["error"])
        sys.exit(1)
    role_name = {r["id"]: r["displayName"] for r in roles}

    eligible = get_all(
        f"{GRAPH}/roleManagement/directory/roleEligibilityScheduleInstances"
        "?$select=principalId,roleDefinitionId,directoryScopeId,memberType", headers)
    if isinstance(eligible, dict):
        print(eligible["error"])
        print("\nIf this is a 403: the auditor app can read ACTIVE roles but not ELIGIBLE "
              "ones yet.\nGrant it RoleEligibilitySchedule.Read.Directory (read-only), then "
              "re-run. That permission gap is itself a finding for your report.")
        sys.exit(1)

    cache = {}
    rows = []
    for e in eligible:
        pid = e["principalId"]
        if pid not in cache:
            cache[pid] = resolve_principal(pid, headers)
        kind, name = cache[pid]
        role = role_name.get(e["roleDefinitionId"], e["roleDefinitionId"])
        scope = "tenant-wide" if e.get("directoryScopeId") == "/" else e.get("directoryScopeId")
        rows.append((role, kind, name, scope, e.get("memberType", "")))

    print(f"{'Role (ELIGIBLE, not active)':<34} {'Principal type':<16} {'Principal':<35} "
          f"{'Scope':<12} Via")
    print("-" * 112)
    for role, kind, name, scope, mtype in sorted(rows):
        print(f"{role:<34} {kind:<16} {name:<35} {scope:<12} {mtype}")
    print("-" * 112)
    print(f"{len(rows)} eligible directory-role assignment(s) - none of these appear in "
          "/roleManagement/directory/roleAssignments,")
    print("so none are counted by check_global_admin_count / check_privileged_* as they stand.")


if __name__ == "__main__":
    main()
