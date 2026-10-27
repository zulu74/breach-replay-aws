"""Small, reused pieces: create and fully tear down a disposable canary identity."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

CANARY_TAG = {"Key": "breach-replay-canary", "Value": "true"}


def canary_name(prefix: str) -> str:
    return f"{prefix}-canary-{uuid.uuid4().hex[:8]}"


def create_canary_user(iam, name: str) -> str:
    """A brand-new IAM user with no permissions. Every scenario grants it only what
    that one attack step needs, then deletes it in cleanup — nothing persists."""
    iam.create_user(UserName=name, Tags=[CANARY_TAG])
    return name


def delete_user_fully(iam, name: str) -> None:
    """Undo everything a scenario might have attached, in the order IAM requires."""
    try:
        for pol in iam.list_attached_user_policies(UserName=name).get("AttachedPolicies", []):
            iam.detach_user_policy(UserName=name, PolicyArn=pol["PolicyArn"])
        for pol_name in iam.list_user_policies(UserName=name).get("PolicyNames", []):
            iam.delete_user_policy(UserName=name, PolicyName=pol_name)
        for key in iam.list_access_keys(UserName=name).get("AccessKeyMetadata", []):
            iam.delete_access_key(UserName=name, AccessKeyId=key["AccessKeyId"])
        try:
            iam.delete_login_profile(UserName=name)
        except ClientError as e:
            if e.response["Error"]["Code"] != "NoSuchEntity":
                raise
        iam.delete_user(UserName=name)
    except ClientError as e:
        if e.response["Error"]["Code"] != "NoSuchEntity":
            raise


def delete_role_fully(iam, name: str) -> None:
    try:
        for pol in iam.list_attached_role_policies(RoleName=name).get("AttachedPolicies", []):
            iam.detach_role_policy(RoleName=name, PolicyArn=pol["PolicyArn"])
        for pol_name in iam.list_role_policies(RoleName=name).get("PolicyNames", []):
            iam.delete_role_policy(RoleName=name, PolicyName=pol_name)
        iam.delete_role(RoleName=name)
    except ClientError as e:
        if e.response["Error"]["Code"] != "NoSuchEntity":
            raise


def wait_for_iam_propagation(seconds: float = 8.0) -> None:
    """IAM is eventually consistent; a freshly created principal can 403 for a few
    seconds. Cheaper and more honest than retry-on-failure loops scattered everywhere."""
    time.sleep(seconds)


def dumps(doc: dict) -> str:
    return json.dumps(doc)
