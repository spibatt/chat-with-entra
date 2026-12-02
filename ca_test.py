"""ca_test.py - Stage 1: list Conditional Access policies in a readable form.

Needs Policy.Read.All (application permission, already granted).
Read-only: one GET endpoint, app token via client credentials.
Run from ~/chatwithentra with the venv active:  python ca_test.py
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


def summarize(values: list | None) -> str:
    """Show keywords like 'All' as-is; show GUIDs only as a count (names come later)."""
    if not values:
        return "-"
    words = [v for v in values if "-" not in v]  # 'All', 'GuestsOrExternalUsers', ...
    ids = len(values) - len(words)
    parts = words + ([f"{ids} ID(s)"] if ids else [])
    return ", ".join(parts)


def main() -> None:
    headers = {"Authorization": f"Bearer {get_token()}"}
    resp = requests.get(
        f"{GRAPH}/identity/conditionalAccess/policies"
        "?$select=displayName,state,conditions,grantControls",
        headers=headers,
        timeout=30,
    )
    print("HTTP", resp.status_code)
    if resp.status_code != 200:
        print(resp.json().get("error", {}).get("message", resp.text))
        sys.exit(1)

    policies = resp.json().get("value", [])
    for p in policies:
        cond = p.get("conditions") or {}
        users = cond.get("users") or {}
        apps = cond.get("applications") or {}
        grant = p.get("grantControls") or {}

        print("\n" + "=" * 70)
        print("Policy:       ", p["displayName"])
        print("State:        ", p["state"])
        print("Users in:     ", summarize(users.get("includeUsers")),
              "| groups:", summarize(users.get("includeGroups")),
              "| roles:", summarize(users.get("includeRoles")))
        print("Users out:    ", summarize(users.get("excludeUsers")),
              "| groups:", summarize(users.get("excludeGroups")),
              "| roles:", summarize(users.get("excludeRoles")))
        print("Apps:         ", summarize(apps.get("includeApplications")))
        print("Client apps:  ", ", ".join(cond.get("clientAppTypes") or []) or "-")
        controls = list(grant.get("builtInControls") or [])
        strength = grant.get("authenticationStrength")
        if strength:  # e.g. "Phishing-resistant MFA" is stored here, not in builtInControls
            controls.append(f"authStrength: {strength.get('displayName', strength.get('id'))}")
        print("Grant:        ", f" {grant.get('operator', '')} ".join(controls) or "-")

    print("\n" + "=" * 70)
    print(f"{len(policies)} Conditional Access policies")


if __name__ == "__main__":
    main()
