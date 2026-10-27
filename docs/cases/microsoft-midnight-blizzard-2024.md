# Microsoft / Midnight Blizzard (2024) — legacy account to privileged mailbox access

**What happened (per Microsoft's own incident blog):** A low-and-slow password spray,
run through residential proxies, compromised a **legacy, non-production test tenant
account with no MFA**. The attacker used that foothold to take over a **legacy test
OAuth application** that had elevated access to Microsoft's corporate environment,
created additional malicious OAuth apps and a new user account, and granted those apps
the Exchange Online `full_access_as_app` role — which reaches *every* mailbox. They then
used Exchange Web Services to collect corporate email, detected 12 January 2024.
Attributed to Russia's SVR (also tracked as APT29 / Cozy Bear).

**Detection in this project — the whole chain is covered, not just one step:**
| Step | Detection | Catalog action |
|---|---|---|
| No-MFA sign-in | `CONSOLE_LOGIN_NO_MFA` | `QUARANTINE_IAM_USER` |
| New admin/privileged grant | `ADMIN_PRIVILEGE_GRANT` | `QUARANTINE_IAM_USER` |
| Trust opened to an outside identity | `ROLE_TRUST_BACKDOOR` | `REMOVE_EXTERNAL_TRUST` |
| Console access given to a service-style account | `LOGIN_PROFILE_CREATED` | held for human approval |

`src/common/catalog.py`'s `CHAINS` entry ties `CONSOLE_LOGIN_NO_MFA` +
`ADMIN_PRIVILEGE_GRANT` together explicitly as this pattern, and the AI triage layer is
handed that chain hint so its "how does this fit a wider intrusion" answer reflects it.

**Prevention:** `aws_iam_account_password_policy` plus the (optional) org-level
`identity-hardening` guardrail denies `CreateLoginProfile`/`UpdateLoginProfile` outright
— the equivalent of never allowing a legacy test account to exist with a usable password
in the first place.

**Source:** [Microsoft Security blog, 25 Jan 2024](https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/)
