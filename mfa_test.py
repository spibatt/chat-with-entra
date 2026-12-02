"""mfa_test.py - Stage 1 attacker research: who is an admin, who is a guest,
and who has (not) registered MFA?

Endpoint: /reports/authenticationMethods/userRegistrationDetails
Needs AuditLog.Read.All (application) and Entra ID P1/P2 licensing.
Shows REGISTRATION only - whether MFA is ENFORCED is a separate question (CA policies).
Read-only: GET only, app token via client credentials.
Run from ~/chatwithentra with the venv active:  python mfa_test.py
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


def main() -> None:
    headers = {"Authorization": f"Bearer {get_token()}"}
    url = (
        f"{GRAPH}/reports/authenticationMethods/userRegistrationDetails"
        "?$select=userPrincipalName,userType,isAdmin,isMfaRegistered,methodsRegistered"
    )

    users = []
    while url:  # follow pages
        resp = requests.get(url, headers=headers, timeout=30)
        if resp.status_code != 200:
            print(f"HTTP {resp.status_code}")
            print(resp.json().get("error", {}).get("message", resp.text))
            sys.exit(1)
        data = resp.json()
        users.extend(data.get("value", []))
        url = data.get("@odata.nextLink")

    # Admins first, then guests, then everyone else
    users.sort(key=lambda u: (not u.get("isAdmin"), u.get("userType") != "guest",
                              u.get("userPrincipalName", "")))

    print(f"{'User':<45} {'Type':<7} {'Admin':<6} {'MFA reg.':<9} Methods")
    print("-" * 100)
    for u in users:
        methods = ", ".join(u.get("methodsRegistered") or []) or "-"
        print(f"{u['userPrincipalName']:<45} {u.get('userType', ''):<7} "
              f"{'YES' if u.get('isAdmin') else '':<6} "
              f"{'yes' if u.get('isMfaRegistered') else 'NO':<9} {methods}")
    print("-" * 100)

    admins = [u for u in users if u.get("isAdmin")]
    admins_no_mfa = [u for u in admins if not u.get("isMfaRegistered")]
    guests = [u for u in users if u.get("userType") == "guest"]
    print(f"{len(users)} users | {len(admins)} admins, {len(admins_no_mfa)} of them "
          f"WITHOUT MFA registered | {len(guests)} guests")


if __name__ == "__main__":
    main()
