"""Midnight Blizzard (2024): a foothold identity escalates to a privileged one.

Real action: creates a disposable IAM user and attaches AWS's AdministratorAccess
managed policy to it — a real, functioning privilege grant. QUARANTINE_IAM_USER then
attaches an inline deny-all, which an explicit Deny always wins over an Allow, so the
user ends up with zero effective permissions despite the managed policy still attached.
"""
from __future__ import annotations

from attacks.base import Scenario, ScenarioContext
from attacks.helpers import canary_name, create_canary_user, delete_user_fully

ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"


def run(ctx: ScenarioContext) -> dict:
    iam = ctx.clients["iam"]
    name = canary_name(ctx.env.prefix)
    ctx.state["user"] = name
    create_canary_user(iam, name)
    iam.attach_user_policy(UserName=name, PolicyArn=ADMIN_POLICY_ARN)
    return {"notes": [f"Attached AdministratorAccess to canary user {name}."],
            "extras": {"canary_user": name}}


def cleanup(ctx: ScenarioContext) -> None:
    name = ctx.state.get("user")
    if name:
        delete_user_fully(ctx.clients["iam"], name)


SCENARIO = Scenario(
    id="identity-admin-privilege-grant",
    title="AdministratorAccess attached to a new identity",
    cases=("microsoft-midnight-blizzard-2024",),
    detection_key="ADMIN_PRIVILEGE_GRANT",
    engine="live-api",
    level="real-action",
    summary="Attaches AWS's real AdministratorAccess policy to a disposable canary user.",
    run=run,
    cleanup=cleanup,
)
