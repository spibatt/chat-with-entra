#!/usr/bin/env python3
"""
EntraGoat Scenario 1 - save and restore the TENANT-WIDE settings that the
teacher's Pearson-Scenario1-Setup.sh changes but Pearson-Scenario1-Cleanup.sh
does not put back.

  python3 eg_s1_state.py save                 # BEFORE setup  (read-only, GET only)
  python3 eg_s1_state.py restore <file.json>  # AFTER cleanup (writes, asks first)

What it covers (nothing else):
  1. authorizationPolicy.defaultUserRolePermissions  (e.g. allowedToReadOtherUsers)
  2. OAuth2 consent grants of "Microsoft Graph Command Line Tools"
  3. OAuth2 consent grants of "Graph Explorer"
  4. Deletes the /tmp/eg1_*.json files (some contain passwords)

Uses your existing `az login` session (delegated, as you). No secrets in this file.
"""
import glob
import json
import os
import subprocess
import sys
from datetime import datetime, timezone

GRAPH = "https://graph.microsoft.com/v1.0"
CLI_APP_ID = "14d82eec-204b-4c2f-b7e8-296a70dab67e"    # Microsoft Graph Command Line Tools
GE_APP_ID = "de8bc8b5-d9f9-48b1-a8ad-b748da725064"     # Graph Explorer
STATE_DIR = "entragoat"


class AzError(Exception):
    pass


def az(*args):
    """Run az, return parsed JSON ({} for empty output). Raise on any failure."""
    proc = subprocess.run(["az", *args, "-o", "json"], capture_output=True, text=True)
    if proc.returncode != 0:
        raise AzError(f"az {' '.join(args[:4])} ... failed: {proc.stderr.strip()[:300]}")
    out = proc.stdout.strip()
    return json.loads(out) if out else {}


def rest(method, url, params=None, body=None):
    args = ["rest", "--method", method, "--url", url]
    if params:
        args += ["--url-parameters", params]
    if body is not None:
        args += ["--headers", "Content-Type=application/json", "--body", json.dumps(body)]
    return az(*args)


def current_account():
    try:
        acct = az("account", "show")
    except AzError:
        print("Not signed in (or no subscription selected). Sign in first, then re-run:\n"
              "  az login --tenant <your-tenant>.onmicrosoft.com --use-device-code --allow-no-subscriptions")
        sys.exit(1)
    return acct.get("tenantId"), (acct.get("user") or {}).get("name")


def sp_ids(app_id):
    r = rest("GET", f"{GRAPH}/servicePrincipals", f"$filter=appId eq '{app_id}'")
    return [v["id"] for v in r.get("value", [])]


def grants_for(sp_list):
    out = []
    for sp in sp_list:
        r = rest("GET", f"{GRAPH}/oauth2PermissionGrants", f"$filter=clientId eq '{sp}'")
        for g in r.get("value", []):
            out.append({k: g.get(k) for k in
                        ("id", "clientId", "consentType", "principalId", "resourceId", "scope")})
    return out


def read_state():
    pol = rest("GET", f"{GRAPH}/policies/authorizationPolicy")
    cli = sp_ids(CLI_APP_ID)
    ge = sp_ids(GE_APP_ID)
    return {
        "defaultUserRolePermissions": pol.get("defaultUserRolePermissions") or {},
        "cli_sp_ids": cli,
        "cli_grants": grants_for(cli),
        "ge_sp_ids": ge,
        "ge_grants": grants_for(ge),
    }


def norm_scope(s):
    return " ".join(sorted((s or "").split()))


def show_state(st):
    p = st["defaultUserRolePermissions"]
    print(f"  allowedToReadOtherUsers : {p.get('allowedToReadOtherUsers')}")
    print(f"  Graph CLI service principal(s): {len(st['cli_sp_ids'])}, consent grants: {len(st['cli_grants'])}")
    for g in st["cli_grants"]:
        print(f"    - {g['consentType']}: {g['scope']}")
    print(f"  Graph Explorer service principal(s): {len(st['ge_sp_ids'])}, consent grants: {len(st['ge_grants'])}")
    for g in st["ge_grants"]:
        print(f"    - {g['consentType']}: {g['scope']}")


# ---------------------------------------------------------------- save
def cmd_save():
    tenant, user = current_account()
    print(f"Signed in as {user}, tenant {tenant}")
    try:
        st = read_state()
    except AzError as e:
        # Fail closed: no partial "before" file you might later trust.
        print(f"FAIL: could not read state, nothing saved.\n  {e}")
        return 1
    st["tenantId"] = tenant
    st["saved_by"] = user
    st["saved_utc"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    os.makedirs(STATE_DIR, exist_ok=True)
    os.chmod(STATE_DIR, 0o700)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    path = os.path.join(STATE_DIR, f"s1-before-{stamp}.json")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(st, f, indent=2)
    print("BEFORE state:")
    show_state(st)
    print(f"OK: saved {path} (chmod 600). Keep this file until restore is done.")
    return 0


# ---------------------------------------------------------------- restore
def plan_restore(before, now):
    """Pure function: compare states, return a list of actions. Tested offline."""
    actions = []

    # 1. authorizationPolicy: put back every field we saved that differs now.
    #    List-valued fields (e.g. permissionGrantPoliciesAssigned) are sets:
    #    compare them order-insensitively so a reordered list isn't a false diff.
    b, n = before["defaultUserRolePermissions"], now["defaultUserRolePermissions"]

    def differs(bv, nv):
        if isinstance(bv, list) and isinstance(nv, list):
            return sorted(bv) != sorted(nv)
        return bv != nv

    fields = {k: b[k] for k in b if differs(b[k], n.get(k))}
    if fields:
        actions.append(("patch_policy", fields))

    # 2. Graph CLI grants: anything new -> delete; anything changed -> old scope
    before_cli = {g["id"]: g for g in before["cli_grants"]}
    for g in now["cli_grants"]:
        old = before_cli.get(g["id"])
        if old is None:
            actions.append(("delete_grant", g["id"], f"Graph CLI {g['consentType']} grant (not there before)"))
        elif norm_scope(old["scope"]) != norm_scope(g["scope"]):
            actions.append(("patch_grant", g["id"], old["scope"], f"Graph CLI {g['consentType']} grant"))

    # 3. Graph Explorer grants: changed -> old scope; missing -> warn (not recreated)
    now_ge = {g["id"]: g for g in now["ge_grants"]}
    for old in before["ge_grants"]:
        cur = now_ge.get(old["id"])
        if cur is None:
            actions.append(("warn", f"Graph Explorer {old['consentType']} grant {old['id']} is gone; not recreated"))
        elif norm_scope(old["scope"]) != norm_scope(cur["scope"]):
            actions.append(("patch_grant", old["id"], old["scope"], f"Graph Explorer {old['consentType']} grant"))
    return actions


def describe(a):
    if a[0] == "patch_policy":
        return f"PATCH authorizationPolicy -> {a[1]}"
    if a[0] == "delete_grant":
        return f"DELETE {a[2]}"
    if a[0] == "patch_grant":
        return f"PATCH {a[3]} -> scope '{a[2]}'"
    return f"WARN {a[1]}"


def cmd_restore(path):
    with open(path) as f:
        before = json.load(f)
    tenant, user = current_account()
    if tenant != before.get("tenantId"):
        print(f"FAIL: signed in to tenant {tenant}, but the file is for {before.get('tenantId')}. Nothing changed.")
        return 1
    print(f"Signed in as {user}, tenant {tenant}")
    print(f"Before-file saved {before.get('saved_utc')} by {before.get('saved_by')}")

    try:
        now = read_state()
    except AzError as e:
        print(f"FAIL: could not read current state, nothing changed.\n  {e}")
        return 1

    actions = plan_restore(before, now)
    writes = [a for a in actions if a[0] != "warn"]
    print("\nPlanned changes:")
    for a in actions:
        print("  " + describe(a))
    if not actions:
        print("  none: tenant-wide settings already match the before-file")

    if writes:
        # Side effects only on human command.
        if input("\nType RESTORE to apply these changes: ").strip() != "RESTORE":
            print("Aborted. Nothing changed.")
            return 1
        for a in writes:
            try:
                if a[0] == "patch_policy":
                    rest("PATCH", f"{GRAPH}/policies/authorizationPolicy",
                         body={"defaultUserRolePermissions": a[1]})
                elif a[0] == "delete_grant":
                    rest("DELETE", f"{GRAPH}/oauth2PermissionGrants/{a[1]}")
                elif a[0] == "patch_grant":
                    rest("PATCH", f"{GRAPH}/oauth2PermissionGrants/{a[1]}", body={"scope": a[2]})
                print("  done: " + describe(a))
            except AzError as e:
                print("  FAILED: " + describe(a) + f"\n    {e}")

    # Temp files from the setup script (some hold passwords)
    tmp = glob.glob("/tmp/eg1_*.json")
    for p in tmp:
        try:
            os.remove(p)
        except OSError as e:
            print(f"  could not delete {p}: {e}")
    print(f"\nDeleted {len(tmp)} /tmp/eg1_*.json file(s)")

    # Verify by re-reading - trust this, not the 'done' lines.
    try:
        after = read_state()
    except AzError as e:
        print(f"VERIFY: UNKNOWN (could not re-read state): {e}")
        return 1
    left = [a for a in plan_restore(before, after) if a[0] != "warn"]
    left_tmp = glob.glob("/tmp/eg1_*.json")
    if left or left_tmp:
        print("VERIFY: DIFF - still different from the before-file:")
        for a in left:
            print("  " + describe(a))
        for p in left_tmp:
            print("  leftover " + p)
        return 1
    print("VERIFY: MATCH - tenant-wide settings equal the before-file; no /tmp/eg1 files left")
    return 0


def main():
    if len(sys.argv) == 2 and sys.argv[1] == "save":
        return cmd_save()
    if len(sys.argv) == 3 and sys.argv[1] == "restore":
        return cmd_restore(sys.argv[2])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
