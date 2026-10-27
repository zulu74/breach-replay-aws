import pytest

from detector import rules
from tests import events as E
from tests.conftest import ACCOUNT, ATTACKER


def keys(ev, cfg, bump=None):
    return [d["key"] for d in rules.evaluate(ev, cfg, bump)]


# --- McDonald's / Midnight Blizzard: weak auth ---------------------------------------------
def test_console_login_without_mfa_fires(cfg):
    assert keys(E.console_login("No"), cfg) == ["CONSOLE_LOGIN_NO_MFA"]


@pytest.mark.parametrize("ev", [E.console_login("Yes"), E.console_login("No", user_type="AssumedRole"),
                                E.console_login("No", result="Failure")])
def test_console_login_negatives(cfg, ev):
    assert keys(ev, cfg) == []


def test_root_login_without_mfa_is_flagged_but_not_auto_targeted(cfg):
    d = rules.evaluate(E.console_login("No", user_type="Root"), cfg)[0]
    assert d["evidence"]["target_type"] == "root"


# --- Midnight Blizzard: privilege + persistence ---------------------------------------------
def test_admin_policy_attachment_fires(cfg):
    d = rules.evaluate(E.attach_user_policy(), cfg)[0]
    assert d["key"] == "ADMIN_PRIVILEGE_GRANT" and d["evidence"]["target_name"] == "backdoor-user"
    assert d["severity"] == "CRITICAL" and d["technique"] == "T1136.003"


def test_non_admin_policy_ignored(cfg):
    assert keys(E.attach_user_policy("arn:aws:iam::aws:policy/ReadOnlyAccess"), cfg) == []


def test_login_profile_for_other_user_fires_self_service_does_not(cfg):
    assert keys(E.login_profile("svc", "james"), cfg) == ["LOGIN_PROFILE_CREATED"]
    assert keys(E.login_profile("james", "james"), cfg) == []


@pytest.mark.parametrize("quote", [False, True])
def test_role_trust_external_account_fires(cfg, quote):
    ev = E.update_trust({"AWS": f"arn:aws:iam::{ATTACKER}:root"}, quote=quote)
    d = rules.evaluate(ev, cfg)[0]
    assert d["key"] == "ROLE_TRUST_BACKDOOR"
    assert d["evidence"]["untrusted_principals"] == [f"arn:aws:iam::{ATTACKER}:root"]


def test_role_trust_policy_as_dict_and_wildcard(cfg):
    assert keys(E.update_trust({"AWS": "*"}, as_string=False), cfg) == ["ROLE_TRUST_BACKDOOR"]


def test_role_trust_same_account_and_service_are_fine(cfg):
    assert keys(E.update_trust({"AWS": f"arn:aws:iam::{ACCOUNT}:root"}), cfg) == []


def test_trusted_partner_account_can_be_allowlisted(cfg):
    cfg.trusted_account_ids.add(ATTACKER)
    assert keys(E.update_trust({"AWS": f"arn:aws:iam::{ATTACKER}:root"}), cfg) == []


# --- Microsoft AI 38 TB: over-shared storage ------------------------------------------------
def test_bucket_policy_external_account_fires(cfg):
    ev = E.put_bucket_policy({"AWS": f"arn:aws:iam::{ATTACKER}:root"})
    d = rules.evaluate(ev, cfg)[0]
    assert d["key"] == "BUCKET_POLICY_EXTERNAL_GRANT" and d["evidence"]["bucket"] == "data-bkt"


def test_bucket_policy_public_fires_but_org_scoped_wildcard_does_not(cfg):
    assert keys(E.put_bucket_policy("*"), cfg) == ["BUCKET_POLICY_EXTERNAL_GRANT"]
    scoped = {"StringEquals": {"aws:PrincipalOrgID": "o-abc123"}}
    assert keys(E.put_bucket_policy("*", condition=scoped), cfg) == []


def test_bucket_policy_own_account_ok(cfg):
    assert keys(E.put_bucket_policy({"AWS": f"arn:aws:iam::{ACCOUNT}:root"}), cfg) == []


# --- Storm-0558: visibility -----------------------------------------------------------------
def test_stop_logging_fires_failed_attempt_does_not(cfg):
    assert keys(E.stop_logging(), cfg) == ["AUDIT_LOGGING_DISABLED"]
    assert keys(E.stop_logging(error="AccessDenied"), cfg) == []


# --- KFC / Yum!: ransomware -----------------------------------------------------------------
def test_protected_bucket_delete_fires_immediately(cfg):
    cfg.protected_buckets = {"canary"}
    assert keys(E.s3_delete("canary"), cfg) == ["S3_MASS_DELETION"]


def test_unprotected_bucket_needs_threshold_and_fires_once(cfg):
    counts = {}

    def bump(k, ttl):
        counts[k] = counts.get(k, 0) + 1
        return counts[k]

    fired = [keys(E.s3_delete("victim", "DeleteObject"), cfg, bump) for _ in range(6)]
    assert [bool(f) for f in fired] == [False, False, True, False, False, False]


def test_unprotected_bucket_without_counter_is_silent(cfg):
    assert keys(E.s3_delete("victim"), cfg, None) == []


# --- Capital One: stolen role creds ---------------------------------------------------------
def test_guardduty_credential_exfiltration_maps_to_role(cfg):
    d = rules.evaluate(E.guardduty(), cfg)[0]
    assert d["key"] == "IMDS_CREDENTIAL_EXFIL" and d["evidence"]["target_name"] == "web-role"
    assert d["event_time"] == "2026-10-26T08:00:00Z"


def test_other_guardduty_findings_ignored(cfg):
    assert keys(E.guardduty("Recon:EC2/PortProbeUnprotectedPort"), cfg) == []


# --- AI era ---------------------------------------------------------------------------------
def test_bedrock_by_unapproved_principal_fires_responder_role_does_not(cfg):
    d = rules.evaluate(E.bedrock_invoke(), cfg)[0]
    assert d["key"] == "LLMJACKING" and d["evidence"]["target_type"] == "user"
    resp = f"arn:aws:sts::{ACCOUNT}:assumed-role/breach-replay-responder/session"
    assert keys(E.bedrock_invoke(resp), cfg) == []


# --- no self-triggering ---------------------------------------------------------------------
def test_events_from_our_own_automation_are_ignored(cfg):
    ev = E.stop_logging()
    ev["detail"]["userIdentity"] = {"type": "AssumedRole",
                                    "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/breach-replay-responder/x"}
    assert keys(ev, cfg) == []
