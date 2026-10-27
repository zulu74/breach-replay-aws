"""Containment actions. Each one is small, idempotent and reversible.

Reversible on purpose: a false positive must cost minutes, not an outage.
Where an action rewrites a policy, the original is returned in `rollback`
so an operator (or `harness/rollback.py`) can put it back.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from detector.rules import untrusted_principals

QUARANTINE_POLICY = "BreachReplayQuarantine"
REVOKE_POLICY = "BreachReplayRevokeOlderSessions"
BEDROCK_DENY_POLICY = "BreachReplayDenyBedrock"
DELETE_BREAKER_SID = "BreachReplayDeleteCircuitBreaker"

DENY_ALL = {"Version": "2012-10-17",
            "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}
DENY_BEDROCK = {"Version": "2012-10-17",
                "Statement": [{"Effect": "Deny", "Action": "bedrock:*", "Resource": "*"}]}


def _ok(action: str, detail: str, rollback=None) -> dict:
    return {"action": action, "ok": True, "detail": detail, "rollback": rollback}


def _fail(action: str, detail: str) -> dict:
    return {"action": action, "ok": False, "detail": detail, "rollback": None}


def restore_cloudtrail_logging(ev, c, cfg):
    trail = ev.get("trail", "")
    if ev.get("api") == "DeleteTrail":
        return _fail("RESTORE_CLOUDTRAIL_LOGGING",
                     f"Trail {trail} was deleted; cannot restart. Re-apply Terraform and investigate.")
    c["cloudtrail"].start_logging(Name=trail)
    status = c["cloudtrail"].get_trail_status(Name=trail)
    return _ok("RESTORE_CLOUDTRAIL_LOGGING", f"StartLogging called; IsLogging={status.get('IsLogging')}")


def quarantine_iam_user(ev, c, cfg):
    if ev.get("target_type") != "user" or not ev.get("target_name"):
        return _fail("QUARANTINE_IAM_USER", f"target is {ev.get('target_type')}: manual action required")
    c["iam"].put_user_policy(UserName=ev["target_name"], PolicyName=QUARANTINE_POLICY,
                             PolicyDocument=json.dumps(DENY_ALL))
    return _ok("QUARANTINE_IAM_USER", f"Inline deny-all attached to user {ev['target_name']}",
               {"undo": f"aws iam delete-user-policy --user-name {ev['target_name']} --policy-name {QUARANTINE_POLICY}"})


def revoke_role_sessions(ev, c, cfg):
    role = ev.get("target_name", "")
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Deny", "Action": "*", "Resource": "*",
        "Condition": {"DateLessThan": {"aws:TokenIssueTime": now}}}]}
    c["iam"].put_role_policy(RoleName=role, PolicyName=REVOKE_POLICY, PolicyDocument=json.dumps(doc))
    return _ok("REVOKE_ROLE_SESSIONS", f"All sessions of role {role} issued before {now} are denied",
               {"undo": f"aws iam delete-role-policy --role-name {role} --policy-name {REVOKE_POLICY}"})


def _strip_untrusted(policy: dict, trusted: set[str]) -> tuple[dict, int]:
    """Drop Allow statements that grant to untrusted principals. Returns (policy, removed_count)."""
    kept, removed = [], 0
    statements = policy.get("Statement", [])
    statements = statements if isinstance(statements, list) else [statements]
    for st in statements:
        probe = {"Statement": [st]}
        if untrusted_principals(probe, trusted):
            removed += 1
        else:
            kept.append(st)
    return {**policy, "Statement": kept}, removed


def remove_external_trust(ev, c, cfg):
    role = ev.get("target_name", "")
    original = c["iam"].get_role(RoleName=role)["Role"]["AssumeRolePolicyDocument"]
    fixed, removed = _strip_untrusted(original, cfg.trusted_account_ids)
    if not fixed["Statement"]:  # a trust policy needs >=1 statement: fail closed
        fixed["Statement"] = [{"Effect": "Deny", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]
    c["iam"].update_assume_role_policy(RoleName=role, PolicyDocument=json.dumps(fixed))
    return _ok("REMOVE_EXTERNAL_TRUST", f"Removed {removed} untrusted statement(s) from role {role}",
               {"original_trust_policy": original})


def remove_external_bucket_grant(ev, c, cfg):
    bucket = ev.get("bucket", "")
    try:
        raw = c["s3"].get_bucket_policy(Bucket=bucket)["Policy"]
    except ClientError as e:
        return _fail("REMOVE_EXTERNAL_BUCKET_GRANT", f"get_bucket_policy: {e.response['Error']['Code']}")
    original = json.loads(raw)
    fixed, removed = _strip_untrusted(original, cfg.trusted_account_ids)
    if fixed["Statement"]:
        c["s3"].put_bucket_policy(Bucket=bucket, Policy=json.dumps(fixed))
    else:
        c["s3"].delete_bucket_policy(Bucket=bucket)
    return _ok("REMOVE_EXTERNAL_BUCKET_GRANT", f"Removed {removed} external grant(s) from {bucket}",
               {"original_bucket_policy": original})


def lock_bucket_deletes(ev, c, cfg):
    bucket = ev.get("bucket", "")
    try:
        existing = json.loads(c["s3"].get_bucket_policy(Bucket=bucket)["Policy"])
    except ClientError as e:
        if e.response["Error"]["Code"] != "NoSuchBucketPolicy":
            return _fail("LOCK_BUCKET_DELETES", f"get_bucket_policy: {e.response['Error']['Code']}")
        existing = {"Version": "2012-10-17", "Statement": []}
    stmts = [s for s in existing["Statement"] if s.get("Sid") != DELETE_BREAKER_SID]
    breaker = {"Sid": DELETE_BREAKER_SID, "Effect": "Deny", "Principal": "*",
               "Action": ["s3:DeleteObject", "s3:DeleteObjectVersion", "s3:PutLifecycleConfiguration"],
               "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}
    if cfg.break_glass_arns:
        breaker["Condition"] = {"ArnNotEquals": {"aws:PrincipalArn": cfg.break_glass_arns}}
    stmts.append(breaker)
    c["s3"].put_bucket_policy(Bucket=bucket, Policy=json.dumps({**existing, "Statement": stmts}))
    return _ok("LOCK_BUCKET_DELETES", f"Delete circuit breaker set on {bucket}",
               {"undo": f"remove Sid {DELETE_BREAKER_SID} from the bucket policy of {bucket}"})


def deny_bedrock_access(ev, c, cfg):
    name, kind = ev.get("target_name", ""), ev.get("target_type")
    if not name:
        return _fail("DENY_BEDROCK_ACCESS", "no target principal in the event")
    if kind == "user":
        c["iam"].put_user_policy(UserName=name, PolicyName=BEDROCK_DENY_POLICY,
                                 PolicyDocument=json.dumps(DENY_BEDROCK))
    else:
        c["iam"].put_role_policy(RoleName=name, PolicyName=BEDROCK_DENY_POLICY,
                                 PolicyDocument=json.dumps(DENY_BEDROCK))
    return _ok("DENY_BEDROCK_ACCESS", f"bedrock:* denied for {kind} {name}")


PLAYBOOKS = {
    "RESTORE_CLOUDTRAIL_LOGGING": restore_cloudtrail_logging,
    "QUARANTINE_IAM_USER": quarantine_iam_user,
    "REVOKE_ROLE_SESSIONS": revoke_role_sessions,
    "REMOVE_EXTERNAL_TRUST": remove_external_trust,
    "REMOVE_EXTERNAL_BUCKET_GRANT": remove_external_bucket_grant,
    "LOCK_BUCKET_DELETES": lock_bucket_deletes,
    "DENY_BEDROCK_ACCESS": deny_bedrock_access,
}
