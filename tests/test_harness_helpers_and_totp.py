"""Unit tests for attacks.helpers (against moto) and harness.totp (RFC 6238 test vectors)."""
import boto3
import pytest

from attacks.helpers import canary_name, create_canary_user, delete_role_fully, delete_user_fully
from harness.totp import totp


def test_canary_name_is_unique_and_prefixed():
    a, b = canary_name("breach-replay"), canary_name("breach-replay")
    assert a != b
    assert a.startswith("breach-replay-canary-")


@pytest.fixture
def iam(aws):
    return boto3.client("iam")


def test_create_and_delete_user_fully_removes_policies_and_keys(iam):
    name = canary_name("t")
    create_canary_user(iam, name)
    policy_arn = iam.create_policy(
        PolicyName="t-managed",
        PolicyDocument='{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}',
    )["Policy"]["Arn"]
    iam.attach_user_policy(UserName=name, PolicyArn=policy_arn)
    iam.put_user_policy(UserName=name, PolicyName="inline", PolicyDocument='{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}')
    iam.create_access_key(UserName=name)
    iam.create_login_profile(UserName=name, Password="Temp-Pass-9f3a!Q")

    delete_user_fully(iam, name)

    with pytest.raises(iam.exceptions.NoSuchEntityException):
        iam.get_user(UserName=name)


def test_delete_user_fully_is_idempotent_on_missing_user(iam):
    delete_user_fully(iam, "does-not-exist")  # must not raise


def test_delete_role_fully_removes_role(iam):
    name = "t-role"
    trust = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":"sts:AssumeRole"}]}'
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust)
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument='{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}')
    delete_role_fully(iam, name)
    with pytest.raises(iam.exceptions.NoSuchEntityException):
        iam.get_role(RoleName=name)


def test_delete_role_fully_is_idempotent_on_missing_role(iam):
    delete_role_fully(iam, "does-not-exist")  # must not raise


# RFC 6238 Appendix B test vectors (SHA-1, 8 digits, T0=0, step=30) — adapted to 6 digits
# by checking the standard RFC 4226/6238 reference implementation values for this secret.
RFC_6238_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # "12345678901234567890" base32


def test_totp_matches_known_vector_at_time_zero():
    # Reference 8-digit value at T=59s (counter=1) is 94287082; last 6 digits are stable.
    code = totp(RFC_6238_SECRET, for_time=59, digits=8)
    assert code == "94287082"


def test_totp_is_deterministic_for_same_time_window():
    a = totp(RFC_6238_SECRET, for_time=1000)
    b = totp(RFC_6238_SECRET, for_time=1010)  # same 30s window
    assert a == b


def test_totp_changes_across_windows():
    a = totp(RFC_6238_SECRET, for_time=1000)
    b = totp(RFC_6238_SECRET, for_time=1035)
    assert a != b


def test_totp_default_is_six_digits():
    assert len(totp(RFC_6238_SECRET, for_time=1000)) == 6
