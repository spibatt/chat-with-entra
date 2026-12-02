import base64
import json
import os
from datetime import datetime, timezone

import msal
import requests
from dotenv import load_dotenv

load_dotenv()
TENANT_ID = os.environ["PEARSON_TENANT_ID"]

# 1. Authenticate as the app (client credentials flow)
app = msal.ConfidentialClientApplication(
    client_id=os.environ["PEARSON_CLIENT_ID"],
    client_credential=os.environ["PEARSON_CLIENT_SECRET"],
    authority=f"https://login.microsoftonline.com/{os.environ['PEARSON_TENANT_ID']}",
)
result = app.acquire_token_for_client(scopes=["https://graph.microsoft.com/.default"])
if "access_token" not in result:
    raise SystemExit(f"Token request failed: {result.get('error')}: {result.get('error_description')}")
token = result["access_token"]  # never print this!


# 2. Look inside the token (learning only: this does NOT verify the signature)
def decode_claims(jwt: str) -> dict:
    payload = jwt.split(".")[1]
    payload += "=" * (-len(payload) % 4)  # fix base64 padding
    return json.loads(base64.urlsafe_b64decode(payload))


claims = decode_claims(token)
print("aud:    ", claims["aud"])
print("tid:    ", claims["tid"])
print("roles:  ", claims.get("roles"))
print("expires:", datetime.fromtimestamp(claims["exp"], tz=timezone.utc).astimezone())

# 3. Call Graph with the token: only the fields we need, only 5 users
resp = requests.get(
    "https://graph.microsoft.com/v1.0/users",
    headers={"Authorization": f"Bearer {token}"},
    params={"$select": "displayName,userPrincipalName,userType", "$top": "5"},
    timeout=30,
)
print("\nHTTP", resp.status_code)
resp.raise_for_status()
for u in resp.json()["value"]:
    print(f"- {u['displayName']} | {u['userPrincipalName']} | {u['userType']}")
