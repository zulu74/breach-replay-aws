"""Environment, clients and the sandbox safety guard."""
from __future__ import annotations

import os
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import boto3

ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = ROOT / "scorecard" / "results"
STATE_FILE = ROOT / ".harness_state.json"  # git-ignored: Cognito MFA secrets for the test user

STRATUS_ATTACKER_ACCOUNT = "193672423079"  # fictitious account used by Stratus Red Team samples


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def parse_iso(value: str) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


@dataclass
class Env:
    region: str = "us-east-1"
    prefix: str = "breach-replay"
    sandbox_account: str = ""
    table: str = ""
    detector: str = ""
    responder: str = ""
    canary_bucket: str = ""
    ai_enabled: bool = False
    bedrock_model: str = ""
    api_url: str = ""
    user_pool_id: str = ""
    client_id: str = ""
    leads_table: str = ""
    enum_alarm: str = ""

    @classmethod
    def from_environ(cls, environ=None) -> "Env":
        e = os.environ if environ is None else environ
        return cls(
            region=e.get("AWS_REGION") or e.get("AWS_DEFAULT_REGION") or "us-east-1",
            prefix=e.get("BR_PREFIX", "breach-replay"),
            sandbox_account=e.get("BR_SANDBOX_ACCOUNT", ""),
            table=e.get("BR_TABLE", ""),
            detector=e.get("BR_DETECTOR", ""),
            responder=e.get("BR_RESPONDER", ""),
            canary_bucket=e.get("BR_CANARY_BUCKET", ""),
            ai_enabled=e.get("BR_AI_ENABLED", "0") == "1",
            bedrock_model=e.get("BR_BEDROCK_MODEL", ""),
            api_url=e.get("BR_API_URL", ""),
            user_pool_id=e.get("BR_USER_POOL_ID", ""),
            client_id=e.get("BR_CLIENT_ID", ""),
            leads_table=e.get("BR_LEADS_TABLE", ""),
            enum_alarm=e.get("BR_ENUM_ALARM", ""),
        )

    def missing(self, *names: str) -> list[str]:
        return [n for n in names if not getattr(self, n)]


def client(env: Env, service: str):
    return boto3.client(service, region_name=env.region)


def account_id(env: Env) -> str:
    return client(env, "sts").get_caller_identity()["Account"]


class SafetyError(SystemExit):
    pass


def assert_sandbox(env: Env, sts_account: str) -> None:
    """Refuse to attack anything but the account the operator declared as the sandbox."""
    if not env.sandbox_account:
        raise SafetyError("BR_SANDBOX_ACCOUNT is not set. Run the harness_env output from Terraform first.")
    if sts_account != env.sandbox_account:
        raise SafetyError(f"Refusing to run: your credentials are for account {sts_account} "
                          f"but BR_SANDBOX_ACCOUNT is {env.sandbox_account}.")


def mask(account: str) -> str:
    return "********" + account[-4:] if account else ""


def sleep_until(predicate, timeout_s: float, poll_s: float = 5.0, sleeper=time.sleep, clock=time.monotonic):
    """Poll `predicate()` until it returns something truthy or the timeout passes."""
    deadline = clock() + timeout_s
    while True:
        value = predicate()
        if value:
            return value
        if clock() >= deadline:
            return None
        sleeper(poll_s)


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)
