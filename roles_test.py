"""roles_test.py - Stage 1: who holds which directory role?

Reads role assignments and turns the IDs into names:
  - roleDefinitionId -> role name   (/roleManagement/directory/roleDefinitions)
  - principalId      -> user name   (/users/{id})              needs User.Read.All
                     -> app name    (/servicePrincipals/{id})  needs Application.Read.All
                     -> otherwise "unknown (group?)"           (groups not readable yet)

Read-only: GET requests only, app token via client credentials.
Run from ~/chatwithentra with the venv active:  python roles_test.py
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


def get_all(url: str, headers: dict) -> list:
    """GET a list endpoint and follow @odata.nextLink pages. Stops on any error."""
    items = []
    while url:
        resp = requests.get(url, headers=headers, timeout=30)
        if resp.status_code != 200:
            print(f"HTTP {resp.status_code} for {url.split('?')[0]}")
            print(resp.json().get("error", {}).get("message", resp.text))
            sys.exit(1)
        data = resp.json()
        items.extend(data.get("value", []))
        url = data.get("@odata.nextLink")
    return items


def resolve_principal(object_id: str, headers: dict) -> tuple[str, str]:
    """Return (type, name) for a principal ID by asking each endpoint in turn."""
    for endpoint, kind in (("users", "User"), ("servicePrincipals", "ServicePrincipal")):
        resp = requests.get(
            f"{GRAPH}/{endpoint}/{object_id}?$select=displayName",
            headers=headers,
            timeout=30,
        )
        if resp.status_code == 200:
            return kind, resp.json()["displayName"]
        if resp.status_code == 403:
            return "?", f"403 on /{endpoint} - permission missing or old token"
        # 404 = "not this type", so try the next endpoint
    return "Unknown", "not a user or service principal (group?)"


def main() -> None:
    headers = {"Authorization": f"Bearer {get_token()}"}

    # 1. All role definitions, once: id -> role name
    roles = get_all(
        f"{GRAPH}/roleManagement/directory/roleDefinitions?$select=id,displayName", headers
    )
    role_name = {r["id"]: r["displayName"] for r in roles}

    # 2. All role assignments
    assignments = get_all(
        f"{GRAPH}/roleManagement/directory/roleAssignments"
        "?$select=principalId,roleDefinitionId,directoryScopeId",
        headers,
    )

    # 3. Resolve each principal once (cache), then print sorted by role
    cache = {}
    rows = []
    for a in assignments:
        pid = a["principalId"]
        if pid not in cache:
            cache[pid] = resolve_principal(pid, headers)
        kind, name = cache[pid]
        role = role_name.get(a["roleDefinitionId"], a["roleDefinitionId"])
        rows.append((role, kind, name, a["directoryScopeId"]))

    print(f"{'Role':<40} {'Type':<17} {'Holder':<40} Scope")
    print("-" * 105)
    for role, kind, name, scope in sorted(rows):
        print(f"{role:<40} {kind:<17} {name:<40} {scope}")
    print("-" * 105)
    print(f"{len(rows)} role assignments, {len(cache)} distinct principals")


if __name__ == "__main__":
    main()
