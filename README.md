# Chat with Your Entra

**Author:** Frederico Azevedo · Solo capstone project, Cybersteps IAM bootcamp (Dec 2026)

A read-only AI agent that audits a Microsoft Entra ID tenant for identity-security
misconfigurations, explains each finding with evidence and a remediation, and generates a
reproducible audit report. Built as the capstone for a Cybersteps IAM bootcamp and validated
against [EntraGoat](https://github.com/semperis/EntraGoat), a vulnerable-by-design lab.

## Design principle

**Prompts guide, code guarantees.** Detection, counting and verdicts live in Python; the
language model only explains and connects findings — it can add context, never decide or drop
a finding. Every tool is read-only (Graph `GET` only); there is deliberately no generic
"call any URL" capability. Any action with side effects (generating a report) runs only on an
explicit human command, because tenant data can carry injected instructions.

## How it works

Two tenants, one local bridge:

- **Brain** — an Azure OpenAI deployment in one tenant writes the explanations.
- **Target** — the Entra ID tenant being audited, read via Microsoft Graph with an app-only
  token (client credentials).
- **Bridge** — `entra_agent.py` runs locally and is the only thing that talks to both; the two
  tenants never talk to each other.

Reports are built from a single **snapshot**: every check runs once in `record` mode, all
Graph answers are saved with a timestamp, then checks `replay` against that snapshot — so the
same snapshot always yields the same findings (idempotent, point-in-time evidence).

## Checks

Deterministic, code-driven checks (the model only writes the per-finding explanation):

| Check | What it flags |
|---|---|
| `check_admin_mfa_registration` | Admins with no MFA method registered |
| `check_admin_ca_coverage` | Admins not covered by an enforced Conditional Access MFA policy |
| `check_legacy_auth_blocked` | Legacy authentication not blocked by Conditional Access |
| `check_security_defaults` | Security Defaults off and not rebuilt in Conditional Access |
| `check_global_admin_count` | Human Global Administrator count vs. guidance (2–4) |
| `check_privileged_service_principals` | Service principals holding privileged roles or dangerous Graph permissions |
| `check_app_owner_escalation` | App owners who could add a credential and take over the app's rights |
| `check_privileged_groups` | Groups that hold directory roles (hidden role holders, owner escalation) |
| `check_pim_eligible` | Principals **PIM-eligible** for a privileged role (invisible to active-assignment checks) |

Every check carries a code-printed `LIMITS` line stating what it does **not** cover.

## Setup

### Prerequisites

- Python 3.10+
- An Azure OpenAI deployment (endpoint, key, deployment name)
- An app registration in the target tenant for app-only Graph access

### Auditor app permissions

Grant the app these **read-only application** permissions (admin-consented). Each is the
least-privileged permission for the endpoints the checks call:

- `User.Read.All`
- `RoleManagement.Read.Directory`
- `Policy.Read.All`
- `Application.Read.All`
- `AuditLog.Read.All`
- `GroupMember.Read.All`

### Environment

Copy the template and fill it in (never commit this file):

```bash
cp .env.example .env
```

```dotenv
# Brain: Azure OpenAI
AZURE_OPENAI_BASE_URL=https://<your-endpoint>/
AZURE_OPENAI_API_KEY=<key>
AZURE_OPENAI_DEPLOYMENT=<deployment-name>

# Target: Entra ID tenant (auditor app)
PEARSON_TENANT_ID=<tenant-id>
PEARSON_CLIENT_ID=<app-client-id>
PEARSON_CLIENT_SECRET=<app-client-secret>
```

### Install

```bash
python -m venv .venv
source .venv/bin/activate
pip install msal requests openai python-dotenv
```

## Usage

Run from the project root with the virtualenv active:

```bash
python entra_agent.py                          # interactive chat (ask "Who are the Global Admins?")
python entra_agent.py report                   # new snapshot -> all checks -> Markdown report
python entra_agent.py report snapshots/X.json  # regenerate a report from a saved snapshot
```

Inside the chat, typing `audit report` runs the same code-driven report. Reports are written to
`reports/` and snapshots to `snapshots/` — both contain tenant data and are git-ignored.

## Tests

All logic that can be isolated from Graph is unit-tested offline with fake data — no tenant
access required:

```bash
python test_admin_ca_coverage.py
python test_security_defaults.py
python test_stage3_checks.py
python test_privileged_groups.py
python test_pim_eligible.py
python test_privileged_groups_sp.py
python test_report.py            # offline end-to-end: fake tenant + fake model
```

## Project layout

```
entra_agent.py          # the agent: tools, checks, snapshot/report pipeline
test_*.py               # offline unit and end-to-end tests
eg4_recon.py            # read-only recon: enumerate PIM-eligible directory-role assignments
*_test.py               # Stage-1 recon helpers (roles, CA policies, MFA registration, token)
.env                    # secrets (git-ignored)
snapshots/ reports/     # tenant data output (git-ignored)
```

## Security notes

- **Read-only by design.** The agent only issues Graph `GET` requests.
- **No secrets in the repo.** Credentials come from `.env`; `.env`, `.venv/`, `snapshots/`,
  `reports/` and lab artifacts are in `.gitignore`.
- **Snapshots and reports contain tenant data** (UPNs, object IDs). Keep them out of version
  control; redact before sharing.
- This is a **lab / educational project**. Run it only against tenants you are authorized to
  audit.

## Acknowledgements

Tested against [EntraGoat](https://github.com/semperis/EntraGoat) by Semperis. The recurring
lesson of the project: keep detection in code, keep the model to explanation, and make an audit
name what it does not yet check.

## Author

Built by **Frederico Azevedo**, Junior SOC Analyst in training (CompTIA Security+).
[LinkedIn](https://www.linkedin.com/in/freeazevedo) · [TryHackMe](https://tryhackme.com/p/spibat)
