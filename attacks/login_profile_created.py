"""Midnight Blizzard (2024) / McDonald's-style pattern: a console password appears for an
identity that should never have one (a legacy test account, a service account).

Real action: creates a disposable IAM user (no console access), then — playing the
attacker's role with the sandbox's own admin credentials, exactly as a compromised admin
session would — gives that user a console password it never had. This is the one
detection the catalog marks `approval: True`: the pipeline notifies and PARKS the
containment for a human, rather than acting alone, which this run demonstrates.
"""
from __future__ import annotations

from attacks.base import Scenario, ScenarioContext
from attacks.helpers import canary_name, create_canary_user, delete_user_fully


def run(ctx: ScenarioContext) -> dict:
    iam = ctx.clients["iam"]
    name = canary_name(ctx.env.prefix)
    ctx.state["user"] = name
    create_canary_user(iam, name)
    iam.create_login_profile(UserName=name, Password="Temp-Pass-9f3a!Q", PasswordResetRequired=True)
    return {"notes": [f"Created console password for canary user {name} (target != actor, "
                      "as the real pattern is one identity acting on another's)."],
            "extras": {"canary_user": name}}


def cleanup(ctx: ScenarioContext) -> None:
    name = ctx.state.get("user")
    if name:
        delete_user_fully(ctx.clients["iam"], name)


SCENARIO = Scenario(
    id="identity-console-password-for-service-account",
    title="Console password created for an identity that shouldn't have one",
    cases=("microsoft-midnight-blizzard-2024", "mcdonalds-mchire-2025"),
    detection_key="LOGIN_PROFILE_CREATED",
    engine="live-api",
    level="real-action",
    summary="Creates a real IAM user and gives it a console password, the same shape as "
            "handing a legacy or service account human-style access.",
    run=run,
    cleanup=cleanup,
)
