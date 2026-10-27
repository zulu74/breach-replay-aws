import json
import time

import boto3
import pytest

from common.config import Config
from common.store import DetectionStore
from detector import handler as detector
from responder import handler as responder
from responder import playbooks
from tests import events as E
from tests.conftest import ACCOUNT, ATTACKER


def clients(cfg):
    return responder.build_clients(cfg)


def external_stmt():
    return {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ATTACKER}:root"}, "Action": "sts:AssumeRole"}


# --- individual playbooks (moto) -------------------------------------------------------------
def test_quarantine_user_attaches_deny_all(aws, cfg):
    iam = boto3.client("iam")
    iam.create_user(UserName="u1")
    r = playbooks.quarantine_iam_user({"target_type": "user", "target_name": "u1"}, clients(cfg), cfg)
    assert r["ok"]
    doc = iam.get_user_policy(UserName="u1", PolicyName=playbooks.QUARANTINE_POLICY)["PolicyDocument"]
    assert doc["Statement"][0]["Effect"] == "Deny" and doc["Statement"][0]["Action"] == "*"


def test_quarantine_refuses_root_and_roles(aws, cfg):
    r = playbooks.quarantine_iam_user({"target_type": "root", "target_name": "root"}, clients(cfg), cfg)
    assert not r["ok"] and "manual" in r["detail"]


def test_revoke_role_sessions_adds_token_issue_time_deny(aws, cfg):
    iam = boto3.client("iam")
    iam.create_role(RoleName="web-role", AssumeRolePolicyDocument=json.dumps(E.trust_policy({"AWS": f"arn:aws:iam::{ACCOUNT}:root"})))
    r = playbooks.revoke_role_sessions({"target_name": "web-role"}, clients(cfg), cfg)
    doc = iam.get_role_policy(RoleName="web-role", PolicyName=playbooks.REVOKE_POLICY)["PolicyDocument"]
    assert r["ok"] and "aws:TokenIssueTime" in json.dumps(doc)


def test_remove_external_trust_keeps_legit_statements_and_saves_rollback(aws, cfg):
    iam = boto3.client("iam")
    bad = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}, external_stmt()]}
    iam.create_role(RoleName="r1", AssumeRolePolicyDocument=json.dumps(bad))
    r = playbooks.remove_external_trust({"target_name": "r1"}, clients(cfg), cfg)
    now = iam.get_role(RoleName="r1")["Role"]["AssumeRolePolicyDocument"]["Statement"]
    assert r["ok"] and len(now) == 1 and now[0]["Principal"] == {"Service": "ec2.amazonaws.com"}
    assert len(r["rollback"]["original_trust_policy"]["Statement"]) == 2


def test_remove_external_trust_fails_closed_when_nothing_legit_remains(aws, cfg):
    iam = boto3.client("iam")
    iam.create_role(RoleName="r2", AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [external_stmt()]}))
    playbooks.remove_external_trust({"target_name": "r2"}, clients(cfg), cfg)
    st = iam.get_role(RoleName="r2")["Role"]["AssumeRolePolicyDocument"]["Statement"]
    assert st[0]["Effect"] == "Deny"


def test_remove_external_bucket_grant(aws, cfg):
    s3 = boto3.client("s3")
    s3.create_bucket(Bucket="bkt-one")
    own = {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"}, "Action": "s3:GetObject", "Resource": "arn:aws:s3:::bkt-one/*"}
    ext = {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ATTACKER}:root"}, "Action": "s3:GetObject", "Resource": "arn:aws:s3:::bkt-one/*"}
    s3.put_bucket_policy(Bucket="bkt-one", Policy=json.dumps({"Version": "2012-10-17", "Statement": [own, ext]}))
    r = playbooks.remove_external_bucket_grant({"bucket": "bkt-one"}, clients(cfg), cfg)
    left = json.loads(s3.get_bucket_policy(Bucket="bkt-one")["Policy"])["Statement"]
    assert r["ok"] and len(left) == 1 and ATTACKER not in json.dumps(left)


def test_bucket_policy_removed_entirely_if_only_external(aws, cfg):
    s3 = boto3.client("s3")
    s3.create_bucket(Bucket="bkt-two")
    ext = {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::bkt-two/*"}
    s3.put_bucket_policy(Bucket="bkt-two", Policy=json.dumps({"Version": "2012-10-17", "Statement": [ext]}))
    assert playbooks.remove_external_bucket_grant({"bucket": "bkt-two"}, clients(cfg), cfg)["ok"]
    with pytest.raises(Exception):
        s3.get_bucket_policy(Bucket="bkt-two")


def test_lock_bucket_deletes_is_idempotent_and_preserves_existing_policy(aws, cfg):
    s3 = boto3.client("s3")
    s3.create_bucket(Bucket="bkt-three")
    cfg.break_glass_arns = [f"arn:aws:iam::{ACCOUNT}:role/break-glass"]
    for _ in range(2):
        assert playbooks.lock_bucket_deletes({"bucket": "bkt-three"}, clients(cfg), cfg)["ok"]
    st = json.loads(s3.get_bucket_policy(Bucket="bkt-three")["Policy"])["Statement"]
    assert len(st) == 1 and st[0]["Sid"] == playbooks.DELETE_BREAKER_SID
    assert st[0]["Condition"]["ArnNotEquals"]["aws:PrincipalArn"] == cfg.break_glass_arns


def test_restore_cloudtrail_logging(aws, cfg):
    s3 = boto3.client("s3"); ct = boto3.client("cloudtrail")
    s3.create_bucket(Bucket="trail-logs")
    ct.create_trail(Name="trail-one", S3BucketName="trail-logs")
    ct.start_logging(Name="trail-one"); ct.stop_logging(Name="trail-one")
    assert not ct.get_trail_status(Name="trail-one")["IsLogging"]
    r = playbooks.restore_cloudtrail_logging({"trail": "trail-one", "api": "StopLogging"}, clients(cfg), cfg)
    assert r["ok"] and ct.get_trail_status(Name="trail-one")["IsLogging"]


def test_deleted_trail_is_reported_as_manual(aws, cfg):
    r = playbooks.restore_cloudtrail_logging({"trail": "gone", "api": "DeleteTrail"}, clients(cfg), cfg)
    assert not r["ok"] and "Re-apply Terraform" in r["detail"]


# --- end-to-end: event -> detector -> DynamoDB -> responder -> fix -----------------------------
def run_pipeline(event, cfg, table):
    store = DetectionStore(table)
    ids = detector.process(event, cfg, store)
    return store, ids


def test_pipeline_cloudtrail_stop_is_detected_and_reversed(aws, table, cfg):
    s3 = boto3.client("s3"); ct = boto3.client("cloudtrail")
    s3.create_bucket(Bucket="trail-logs2")
    ct.create_trail(Name="trail-two", S3BucketName="trail-logs2"); ct.start_logging(Name="trail-two"); ct.stop_logging(Name="trail-two")
    store, ids = run_pipeline(E.stop_logging("trail-two"), cfg, table)
    assert len(ids) == 1
    rem = responder.process(ids[0], cfg, store, clients(cfg))
    assert rem["status"] == "SUCCEEDED" and ct.get_trail_status(Name="trail-two")["IsLogging"]
    saved = store.get(ids[0])
    assert saved["status"] == "CONTAINED" and saved["ai"]["source"].startswith("deterministic")
    assert saved["remediation"]["completed_at"] >= saved["detected_at"]


def test_pipeline_deduplicates_redelivered_events(aws, table, cfg):
    store = DetectionStore(table)
    ev = E.stop_logging("t9")
    assert len(detector.process(ev, cfg, store)) == 1
    assert detector.process(ev, cfg, store) == []  # EventBridge is at-least-once


def test_pipeline_midnight_blizzard_chain_is_recognised(aws, table, cfg):
    iam = boto3.client("iam"); iam.create_user(UserName="console-user"); iam.create_user(UserName="backdoor-user")
    store = DetectionStore(table)
    first = detector.process(E.console_login("No"), cfg, store)
    responder.process(first[0], cfg, store, clients(cfg))
    second = detector.process(E.attach_user_policy(), cfg, store)
    responder.process(second[0], cfg, store, clients(cfg))
    chain = store.get(second[0])["ai"]["attack_chain"]
    assert "Midnight Blizzard" in chain
    boto3.client("iam").get_user_policy(UserName="backdoor-user", PolicyName=playbooks.QUARANTINE_POLICY)


def test_pipeline_human_in_the_loop_for_login_profile(aws, table, cfg):
    iam = boto3.client("iam"); iam.create_user(UserName="svc-user")
    store, ids = run_pipeline(E.login_profile("svc-user", "james"), cfg, table)
    rem = responder.process(ids[0], cfg, store, clients(cfg))
    assert rem["status"] == "PENDING_APPROVAL"
    with pytest.raises(Exception):
        iam.get_user_policy(UserName="svc-user", PolicyName=playbooks.QUARANTINE_POLICY)
    out = responder.approve(ids[0], cfg, store, clients(cfg))
    assert out["status"] == "SUCCEEDED" and out["approved"]
    iam.get_user_policy(UserName="svc-user", PolicyName=playbooks.QUARANTINE_POLICY)
    assert responder.approve(ids[0], cfg, store, clients(cfg))["status"] == "IGNORED"


def test_pipeline_failed_playbook_is_recorded_not_raised(aws, table, cfg):
    store, ids = run_pipeline(E.attach_user_policy(user="ghost"), cfg, table)  # user does not exist
    rem = responder.process(ids[0], cfg, store, clients(cfg))
    assert rem["status"] == "FAILED" and store.get(ids[0])["status"] == "FAILED"
