"""Single source of truth for what Breach Replay detects and how it responds.

Used by the detector, the responder, the attack harness, the scorecard
generator and the docs tests, so the story told in the README can never drift
from what the code actually does.

Every entry ties a *detection key* to:
  * the real-world breach (CASES) that motivated it,
  * the MITRE ATT&CK technique it maps to,
  * the single containment action the deterministic playbook will take.
"""
from __future__ import annotations

# ---------------------------------------------------------------------------
# Real incidents. Facts here were checked against the primary sources listed.
# Where a vector is unconfirmed publicly, the entry says so rather than guess.
# ---------------------------------------------------------------------------
CASES = {
    "capital-one-2019": {
        "name": "Capital One",
        "year": 2019,
        "headline": "Misconfigured firewall -> EC2 role credentials -> S3 data copied",
        "confirmed": "FBI complaint: commands run on a server fetched credentials "
        "for a '-WAF-Role', then S3 buckets were listed and synced.",
        "unconfirmed": "Exact entry vector and exact role policy.",
    },
    "mcdonalds-mchire-2025": {
        "name": "McDonald's / McHire (Paradox.ai)",
        "year": 2025,
        "headline": "Default '123456' admin login + IDOR exposed 64M+ applicant chats",
        "confirmed": "Researchers reached an admin account with a default password and "
        "changed a lead_id in an API call to read other applicants' records.",
        "unconfirmed": "MFA status of the account; exact record count.",
    },
    "microsoft-midnight-blizzard-2024": {
        "name": "Microsoft (Midnight Blizzard)",
        "year": 2024,
        "headline": "Password spray on a no-MFA test tenant -> over-privileged OAuth app -> mailboxes",
        "confirmed": "Microsoft: legacy non-production test account without MFA; attacker "
        "took over a legacy test OAuth app with elevated access, created new apps and "
        "a user, granted full_access_as_app. Detected 12 Jan 2024.",
        "unconfirmed": "When the spray began.",
    },
    "microsoft-ai-sas-2023": {
        "name": "Microsoft AI research (38 TB)",
        "year": 2023,
        "headline": "One over-permissive, 30-year storage link in a public repo exposed 38 TB",
        "confirmed": "Wiz: account-level SAS token with full control, expiry moved to 2051, "
        "committed to GitHub in July 2020, found June 2023, revoked 24 June 2023.",
        "unconfirmed": "Whether anyone malicious used it.",
    },
    "microsoft-storm-0558-2023": {
        "name": "Microsoft (Storm-0558)",
        "year": 2023,
        "headline": "Stolen signing key forged tokens; a customer, not Microsoft, noticed",
        "confirmed": "CSRB: intrusion was preventable; Microsoft did not detect it itself; "
        "22 organisations affected.",
        "unconfirmed": "How the key left the secure environment (Microsoft retracted the "
        "crash-dump explanation in March 2024).",
    },
    "yum-kfc-2023": {
        "name": "Yum! Brands (KFC)",
        "year": 2023,
        "headline": "Ransomware + data theft closed fewer than 300 UK restaurants for a day",
        "confirmed": "Yum! 8-K (18 Jan 2023): ransomware on certain IT systems, data taken, "
        "no evidence customer databases were stolen.",
        "unconfirmed": "Initial access vector (not disclosed in the 8-K).",
    },
    "ai-era-llmjacking": {
        "name": "AI era: LLMjacking",
        "year": 2024,
        "headline": "Stolen cloud credentials used to run someone else's LLM bill up",
        "confirmed": "Documented by Sysdig and others; not a single named victim.",
        "unconfirmed": "-",
    },
}

# ---------------------------------------------------------------------------
# Detections. `approval` = containment waits for a human.
# ---------------------------------------------------------------------------
SCENARIOS = {
    "IMDS_CREDENTIAL_EXFIL": {
        "title": "EC2 role credentials used from outside AWS",
        "cases": ["capital-one-2019"],
        "tactic": "Credential Access",
        "technique": "T1552.005",
        "severity": "HIGH",
        "action": "REVOKE_ROLE_SESSIONS",
        "approval": False,
        "prevent": [
            "IMDSv2 required account-wide (stops SSRF-style theft, not on-host code execution)",
            "Least-privilege instance roles (no s3:ListAllMyBuckets + broad read)",
            "SCP denying ec2:RunInstances without IMDSv2",
        ],
    },
    "CONSOLE_LOGIN_NO_MFA": {
        "title": "Console sign-in by an IAM user without MFA",
        "cases": ["mcdonalds-mchire-2025", "microsoft-midnight-blizzard-2024"],
        "tactic": "Initial Access",
        "technique": "T1078.004",
        "severity": "HIGH",
        "action": "QUARANTINE_IAM_USER",
        "approval": False,
        "prevent": [
            "No long-lived IAM users: use IAM Identity Center with phishing-resistant MFA",
            "IAM policy that denies everything except MFA setup until MFA is present",
            "Cognito user pool with MFA = ON for the application tier",
        ],
    },
    "ADMIN_PRIVILEGE_GRANT": {
        "title": "AdministratorAccess attached to a new or existing identity",
        "cases": ["microsoft-midnight-blizzard-2024"],
        "tactic": "Persistence / Privilege Escalation",
        "technique": "T1136.003",
        "severity": "CRITICAL",
        "action": "QUARANTINE_IAM_USER",
        "approval": False,
        "prevent": [
            "Permissions boundaries on every human and automation role",
            "SCP denying iam:AttachUserPolicy for AdministratorAccess outside break-glass",
        ],
    },
    "ROLE_TRUST_BACKDOOR": {
        "title": "IAM role trust policy opened to an untrusted AWS account",
        "cases": ["microsoft-midnight-blizzard-2024"],
        "tactic": "Persistence",
        "technique": "T1098.003",
        "severity": "HIGH",
        "action": "REMOVE_EXTERNAL_TRUST",
        "approval": False,
        "prevent": [
            "IAM Access Analyzer (external access findings)",
            "Resource control policy keeping the organisation's data perimeter",
        ],
    },
    "LOGIN_PROFILE_CREATED": {
        "title": "Console password created for an IAM user",
        "cases": ["microsoft-midnight-blizzard-2024"],
        "tactic": "Persistence",
        "technique": "T1098.001",
        "severity": "MEDIUM",
        "action": "QUARANTINE_IAM_USER",
        "approval": True,  # a human decides: shows the human-in-the-loop path
        "prevent": ["Service accounts have no console access; enforce with SCP"],
    },
    "BUCKET_POLICY_EXTERNAL_GRANT": {
        "title": "Bucket policy grants access to an untrusted account or the public",
        "cases": ["microsoft-ai-sas-2023"],
        "tactic": "Exfiltration",
        "technique": "T1537",
        "severity": "HIGH",
        "action": "REMOVE_EXTERNAL_BUCKET_GRANT",
        "approval": False,
        "prevent": [
            "S3 Block Public Access at account level",
            "Bucket policy condition s3:signatureAge caps how long a presigned link works",
            "Secret scanning (gitleaks) in CI so links never reach a repo",
            "Macie on buckets that hold training data",
        ],
    },
    "AUDIT_LOGGING_DISABLED": {
        "title": "CloudTrail logging stopped or trail deleted",
        "cases": ["microsoft-storm-0558-2023"],
        "tactic": "Defense Evasion",
        "technique": "T1562.008",
        "severity": "CRITICAL",
        "action": "RESTORE_CLOUDTRAIL_LOGGING",
        "approval": False,
        "prevent": [
            "Organisation trail owned by a separate security account",
            "SCP denying cloudtrail:StopLogging / DeleteTrail",
            "Log file validation + KMS-encrypted, versioned log bucket",
        ],
    },
    "S3_MASS_DELETION": {
        "title": "Mass object deletion (ransomware pattern)",
        "cases": ["yum-kfc-2023"],
        "tactic": "Impact",
        "technique": "T1485",
        "severity": "CRITICAL",
        "action": "LOCK_BUCKET_DELETES",
        "approval": False,
        "prevent": [
            "S3 Object Lock (governance/compliance) + versioning",
            "Deny s3:BypassGovernanceRetention and s3:DeleteObjectVersion except break-glass",
            "Backups in a separate account/region",
        ],
    },
    "LLMJACKING": {
        "title": "Bedrock model invoked by an unapproved principal",
        "cases": ["ai-era-llmjacking"],
        "tactic": "Impact",
        "technique": "T1496",
        "severity": "HIGH",
        "action": "DENY_BEDROCK_ACCESS",
        "approval": False,
        "prevent": [
            "Only the AI-triage role may call bedrock:Invoke*/Converse (IAM + SCP)",
            "Bedrock model invocation logging + AWS Budgets alarm",
        ],
    },
}

SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

# Chains of detections that together tell a story. Matched deterministically
# (no AI needed) and also handed to the AI as hints.
CHAINS = [
    (
        frozenset({"CONSOLE_LOGIN_NO_MFA", "ADMIN_PRIVILEGE_GRANT"}),
        "Identity escalation chain: weak-auth foothold followed by privileged identity "
        "(pattern seen in Microsoft/Midnight Blizzard 2024).",
    ),
    (
        frozenset({"ADMIN_PRIVILEGE_GRANT", "ROLE_TRUST_BACKDOOR"}),
        "Persistence chain: new admin plus an external door left open in a role.",
    ),
    (
        frozenset({"IMDS_CREDENTIAL_EXFIL", "BUCKET_POLICY_EXTERNAL_GRANT"}),
        "Credential theft followed by data exfiltration path (Capital One-style).",
    ),
    (
        frozenset({"AUDIT_LOGGING_DISABLED", "S3_MASS_DELETION"}),
        "Blind-then-destroy: logging disabled before destructive activity (ransomware precursor).",
    ),
]
