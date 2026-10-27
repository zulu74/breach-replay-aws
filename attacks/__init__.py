"""Scenario replays: reversible, sandbox-scoped actions that exercise one detection each.

Everything here runs ONLY against resources the harness itself creates (a disposable
canary IAM user, the protected bucket Terraform already seeded for this purpose) or
against the official AWS testing hooks (GuardDuty's sample-finding generator). Nothing
here touches a real identity, a real bucket of data, or any resource outside the
declared sandbox account — `harness.common.assert_sandbox` is checked before every run.

Each module exports one `Scenario`. `harness/runner.py` discovers them via `ALL`.
"""
from __future__ import annotations

from attacks import (
    admin_privilege_grant,
    audit_logging_disabled,
    bedrock_unapproved_invoke,
    bucket_policy_external_grant,
    guardduty_credential_exfil,
    login_profile_created,
    role_trust_backdoor,
    s3_mass_deletion,
)
from attacks.base import Scenario

ALL: list[Scenario] = [
    guardduty_credential_exfil.SCENARIO,   # Capital One
    login_profile_created.SCENARIO,        # McDonald's / Midnight Blizzard (identity step)
    admin_privilege_grant.SCENARIO,        # Midnight Blizzard
    role_trust_backdoor.SCENARIO,          # Midnight Blizzard
    bucket_policy_external_grant.SCENARIO, # Microsoft 38 TB
    audit_logging_disabled.SCENARIO,       # Storm-0558
    s3_mass_deletion.SCENARIO,             # Yum! / KFC
    bedrock_unapproved_invoke.SCENARIO,    # AI-era LLMjacking
]

BY_ID = {s.id: s for s in ALL}
