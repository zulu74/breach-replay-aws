"""Deterministic detection rules.

EventBridge does the coarse filtering; the precise logic lives here so it is
unit-testable without AWS. Every rule is a pure function of (event, config).
Rules never act: they only describe. Acting is the responder's job.
"""
from __future__ import annotations

import json
import re
import urllib.parse
from typing import Callable, Optional

from common.catalog import SCENARIOS
from common.config import Config

ADMIN_POLICY_RE = re.compile(r"[:/]policy/AdministratorAccess$")
_ACCOUNT_RE = re.compile(r"^(?:arn:aws[a-z-]*:(?:iam|sts)::(\d{12}):.+|(\d{12}))$")
# Conditions that make a wildcard principal safe (it is scoped to our org/account/VPC).
_SAFE_CONDITION_KEYS = {
    "aws:principalorgid",
    "aws:principalorgpaths",
    "aws:principalaccount",
    "aws:sourceaccount",
    "aws:sourcevpce",
    "aws:sourcevpc",
    "aws:principalarn",
}
BEDROCK_INVOKE = {"InvokeModel", "InvokeModelWithResponseStream", "Converse", "ConverseStream"}


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _dig(d, *path, default=None):
    for p in path:
        if not isinstance(d, dict):
            return default
        d = d.get(p)
        if d is None:
            return default
    return d


def parse_policy(doc) -> Optional[dict]:
    """CloudTrail gives policies as dicts (S3) or JSON strings (IAM, sometimes URL-encoded)."""
    if isinstance(doc, dict):
        return doc
    if isinstance(doc, str):
        for candidate in (doc, urllib.parse.unquote(doc)):
            try:
                parsed = json.loads(candidate)
                if isinstance(parsed, dict):
                    return parsed
            except ValueError:
                continue
    return None


def _as_list(x):
    return x if isinstance(x, list) else [x]


def _account_of(principal: str) -> Optional[str]:
    m = _ACCOUNT_RE.match(principal)
    return (m.group(1) or m.group(2)) if m else None


def _condition_is_scoping(cond) -> bool:
    if not isinstance(cond, dict):
        return False
    for operator_block in cond.values():
        if isinstance(operator_block, dict):
            for key in operator_block:
                if key.lower() in _SAFE_CONDITION_KEYS:
                    return True
    return False


def untrusted_principals(policy: dict, trusted_accounts: set[str]) -> list[str]:
    """Principals in Allow statements that are public or belong to unknown accounts."""
    found: list[str] = []
    for st in _as_list(policy.get("Statement", [])):
        if not isinstance(st, dict) or st.get("Effect") != "Allow":
            continue
        principal = st.get("Principal")
        if principal is None:
            continue
        if principal == "*" or (isinstance(principal, dict) and "*" in _as_list(principal.get("AWS", []))):
            if not _condition_is_scoping(st.get("Condition")):
                found.append("*")
            continue
        if isinstance(principal, dict):
            for p in _as_list(principal.get("AWS", [])):
                acct = _account_of(str(p))
                if acct and acct not in trusted_accounts:
                    found.append(str(p))
    return found


def _principal(detail: dict) -> str:
    ui = detail.get("userIdentity") or {}
    return ui.get("arn") or ui.get("principalId") or ui.get("userName") or "unknown"


def _issuer_role_name(detail: dict) -> Optional[str]:
    return _dig(detail, "userIdentity", "sessionContext", "sessionIssuer", "userName")


def _ignored(principal: str, cfg: Config) -> bool:
    return any(s and s in principal for s in cfg.ignore_principal_substrings)


def _det(key: str, event: dict, detail: dict, resource: str, evidence: dict,
         dedupe_key: Optional[str] = None, dedupe_ttl: int = 3600) -> dict:
    meta = SCENARIOS[key]
    event_id = detail.get("eventID") or event.get("id") or ""
    return {
        "key": key,
        "title": meta["title"],
        "severity": meta["severity"],
        "tactic": meta["tactic"],
        "technique": meta["technique"],
        "event_id": event_id,
        "event_time": detail.get("eventTime") or event.get("time") or "",
        "account": event.get("account") or detail.get("recipientAccountId") or "",
        "region": event.get("region") or detail.get("awsRegion") or "",
        "principal": _principal(detail),
        "resource": resource,
        "evidence": evidence,
        "dedupe_key": dedupe_key or f"{key}#{event_id}",
        "dedupe_ttl": dedupe_ttl,
    }


# ---------------------------------------------------------------------------
# rules
# ---------------------------------------------------------------------------
def rule_console_login_no_mfa(event, detail, cfg):
    if detail.get("eventName") != "ConsoleLogin":
        return []
    if _dig(detail, "responseElements", "ConsoleLogin") != "Success":
        return []
    if _dig(detail, "additionalEventData", "MFAUsed") != "No":
        return []
    ui = detail.get("userIdentity") or {}
    if ui.get("type") not in ("IAMUser", "Root"):  # SSO/federated logins report MFAUsed=No by design
        return []
    is_root = ui.get("type") == "Root"
    name = "root" if is_root else ui.get("userName", "")
    return [_det("CONSOLE_LOGIN_NO_MFA", event, detail, name,
                 {"target_type": "root" if is_root else "user", "target_name": name,
                  "source_ip": detail.get("sourceIPAddress", "")})]


def rule_admin_grant(event, detail, cfg):
    name = detail.get("eventName")
    if name not in ("AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy"):
        return []
    rp = detail.get("requestParameters") or {}
    arn = rp.get("policyArn", "")
    if not ADMIN_POLICY_RE.search(arn):
        return []
    kind = {"AttachUserPolicy": "user", "AttachRolePolicy": "role", "AttachGroupPolicy": "group"}[name]
    target = rp.get({"user": "userName", "role": "roleName", "group": "groupName"}[kind], "")
    return [_det("ADMIN_PRIVILEGE_GRANT", event, detail, target,
                 {"target_type": kind, "target_name": target, "policy_arn": arn})]


def rule_login_profile(event, detail, cfg):
    if detail.get("eventName") not in ("CreateLoginProfile", "UpdateLoginProfile"):
        return []
    target = (detail.get("requestParameters") or {}).get("userName", "")
    actor = _dig(detail, "userIdentity", "userName", default="")
    if target and target == actor:  # a user changing their own password is normal
        return []
    return [_det("LOGIN_PROFILE_CREATED", event, detail, target,
                 {"target_type": "user", "target_name": target})]


def rule_role_trust(event, detail, cfg):
    name = detail.get("eventName")
    rp = detail.get("requestParameters") or {}
    if name == "UpdateAssumeRolePolicy":
        doc = rp.get("policyDocument")
    elif name == "CreateRole":
        doc = rp.get("assumeRolePolicyDocument")
    else:
        return []
    policy = parse_policy(doc)
    if not policy:
        return []
    bad = untrusted_principals(policy, cfg.trusted_account_ids)
    if not bad:
        return []
    role = rp.get("roleName", "")
    return [_det("ROLE_TRUST_BACKDOOR", event, detail, role,
                 {"target_type": "role", "target_name": role, "untrusted_principals": bad[:10]})]


def rule_bucket_policy(event, detail, cfg):
    if detail.get("eventName") != "PutBucketPolicy":
        return []
    rp = detail.get("requestParameters") or {}
    policy = parse_policy(rp.get("bucketPolicy"))
    if not policy:
        return []
    bad = untrusted_principals(policy, cfg.trusted_account_ids)
    if not bad:
        return []
    bucket = rp.get("bucketName", "")
    return [_det("BUCKET_POLICY_EXTERNAL_GRANT", event, detail, bucket,
                 {"bucket": bucket, "untrusted_principals": bad[:10]})]


def rule_cloudtrail_off(event, detail, cfg):
    if detail.get("eventName") not in ("StopLogging", "DeleteTrail"):
        return []
    trail = (detail.get("requestParameters") or {}).get("name", "")
    return [_det("AUDIT_LOGGING_DISABLED", event, detail, trail,
                 {"trail": trail, "api": detail.get("eventName")})]


def rule_mass_delete(event, detail, cfg, bump: Optional[Callable[[str, int], int]] = None):
    if detail.get("eventSource") != "s3.amazonaws.com":
        return []
    if detail.get("eventName") not in ("DeleteObject", "DeleteObjects"):
        return []
    bucket = (detail.get("requestParameters") or {}).get("bucketName", "")
    principal = _principal(detail)
    evidence = {"bucket": bucket, "api": detail.get("eventName")}
    dedupe = f"S3_MASS_DELETION#{principal}#{bucket}"
    if bucket in cfg.protected_buckets:
        evidence["reason"] = "delete on protected bucket"
        return [_det("S3_MASS_DELETION", event, detail, bucket, evidence, dedupe, 600)]
    if bump is None:
        return []
    minute = (detail.get("eventTime") or "")[:16]
    count = bump(f"del#{principal}#{bucket}#{minute}", 180)
    if count == cfg.mass_delete_threshold:  # fire exactly once per minute-window
        evidence["reason"] = f">= {cfg.mass_delete_threshold} deletes in one minute"
        return [_det("S3_MASS_DELETION", event, detail, bucket, evidence, dedupe, 600)]
    return []


def rule_bedrock(event, detail, cfg):
    if detail.get("eventSource") != "bedrock.amazonaws.com":
        return []
    if detail.get("eventName") not in BEDROCK_INVOKE:
        return []
    principal = _principal(detail)
    if any(s and s in principal for s in cfg.approved_bedrock_substrings):
        return []
    ui = detail.get("userIdentity") or {}
    if ui.get("type") == "IAMUser":
        ttype, tname = "user", ui.get("userName", "")
    else:
        ttype, tname = "role", _issuer_role_name(detail) or ""
    return [_det("LLMJACKING", event, detail, tname or principal,
                 {"target_type": ttype, "target_name": tname,
                  "model_id": (detail.get("requestParameters") or {}).get("modelId", ""),
                  "source_ip": detail.get("sourceIPAddress", "")},
                 dedupe_key=f"LLMJACKING#{principal}", dedupe_ttl=600)]


def rule_guardduty(event, detail, cfg):
    ftype = detail.get("type", "")
    if not ftype.startswith("UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration"):
        return []
    akd = _dig(detail, "resource", "accessKeyDetails", default={}) or {}
    role = akd.get("userName", "")
    return [{
        **_det("IMDS_CREDENTIAL_EXFIL", event, {"eventID": detail.get("id"),
                                                "eventTime": _dig(detail, "service", "eventFirstSeen") or event.get("time")},
               role, {"target_type": "role", "target_name": role, "finding_type": ftype,
                      "guardduty_severity": detail.get("severity")}),
        "principal": akd.get("principalId", "unknown"),
    }]


_API_RULES = [
    rule_console_login_no_mfa, rule_admin_grant, rule_login_profile, rule_role_trust,
    rule_bucket_policy, rule_cloudtrail_off, rule_bedrock,
]


def evaluate(event: dict, cfg: Config,
             bump: Optional[Callable[[str, int], int]] = None) -> list[dict]:
    """Return zero or more detections for one EventBridge event."""
    detail = event.get("detail") or {}
    if event.get("detail-type") == "GuardDuty Finding":
        return rule_guardduty(event, detail, cfg)
    if detail.get("errorCode"):  # a failed API call is not a successful attack
        return []
    if _ignored(_principal(detail), cfg):
        return []
    out: list[dict] = []
    for rule in _API_RULES:
        out.extend(rule(event, detail, cfg))
    out.extend(rule_mass_delete(event, detail, cfg, bump))
    return out
