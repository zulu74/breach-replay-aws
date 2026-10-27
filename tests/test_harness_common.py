"""Unit tests for harness.common — the account safety guard above all else."""
import pytest

from harness.common import Env, SafetyError, assert_sandbox, mask


def test_assert_sandbox_refuses_when_unset():
    env = Env(sandbox_account="")
    with pytest.raises(SafetyError):
        assert_sandbox(env, "123456789012")


def test_assert_sandbox_refuses_wrong_account():
    env = Env(sandbox_account="123456789012")
    with pytest.raises(SafetyError):
        assert_sandbox(env, "999999999999")


def test_assert_sandbox_allows_matching_account():
    env = Env(sandbox_account="123456789012")
    assert_sandbox(env, "123456789012")  # must not raise


def test_mask_keeps_only_last_four():
    assert mask("123456789012") == "********9012"


def test_mask_empty():
    assert mask("") == ""


def test_env_from_environ_reads_and_defaults():
    env = Env.from_environ({"AWS_REGION": "eu-west-1", "BR_TABLE": "t1"})
    assert env.region == "eu-west-1"
    assert env.table == "t1"
    assert env.prefix == "breach-replay"  # default
    assert env.ai_enabled is False
