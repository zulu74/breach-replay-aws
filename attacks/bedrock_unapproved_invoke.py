"""AI-era pattern: LLMjacking — stolen or over-broad credentials used to run someone else's
model bill up. Not tied to one named breach; documented by multiple cloud security vendors.

Real action: creates a disposable IAM user, grants it ONLY bedrock:InvokeModel, and makes
one real call to a widely available on-demand model (Amazon Titan Text Lite by default —
no model-access approval needed on a new account, unlike some Anthropic models). The
detector fires on ANY Bedrock invocation by a principal other than the responder itself,
regardless of which model, so this exercises the real rule without needing Claude access.
"""
from __future__ import annotations

import json

import boto3

from attacks.base import Scenario, ScenarioContext
from attacks.helpers import canary_name, create_canary_user, delete_user_fully, wait_for_iam_propagation

DEFAULT_MODEL = "amazon.titan-text-lite-v1"
POLICY_NAME = "BreachReplayCanaryBedrockInvoke"


def run(ctx: ScenarioContext) -> dict:
    iam = ctx.clients["iam"]
    name = canary_name(ctx.env.prefix)
    ctx.state["user"] = name
    create_canary_user(iam, name)
    doc = {"Version": "2012-10-17",
           "Statement": [{"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": "*"}]}
    iam.put_user_policy(UserName=name, PolicyName=POLICY_NAME, PolicyDocument=json.dumps(doc))
    keys = iam.create_access_key(UserName=name)["AccessKey"]
    wait_for_iam_propagation()

    model = ctx.env.bedrock_model or DEFAULT_MODEL
    session = boto3.Session(aws_access_key_id=keys["AccessKeyId"], aws_secret_access_key=keys["SecretAccessKey"],
                            region_name=ctx.env.region)
    bedrock = session.client("bedrock-runtime")
    try:
        bedrock.invoke_model(modelId=model,
                             body=json.dumps({"inputText": "Say OK.", "textGenerationConfig": {"maxTokenCount": 8}}))
        note = f"Canary user {name} successfully invoked {model} (unapproved principal, as the rule requires)."
    except Exception as exc:  # noqa: BLE001
        note = (f"Canary user {name} attempted to invoke {model} but it failed ({type(exc).__name__}). "
                "A FAILED call is not detected by design (see src/detector/rules.evaluate): this scenario "
                "needs an AWS account with access to at least one Bedrock model. Try BR_BEDROCK_MODEL=<a "
                "model you have access to>.")
        return {"outcome": "skipped", "notes": [note], "extras": {"canary_user": name, "model": model}}
    return {"notes": [note], "extras": {"canary_user": name, "model": model}}


def cleanup(ctx: ScenarioContext) -> None:
    name = ctx.state.get("user")
    if name:
        delete_user_fully(ctx.clients["iam"], name)


SCENARIO = Scenario(
    id="ai-era-llmjacking",
    title="Bedrock model invoked by an unapproved principal",
    cases=("ai-era-llmjacking",),
    detection_key="LLMJACKING",
    engine="live-api",
    level="real-action",
    summary="A disposable IAM user with only bedrock:InvokeModel makes one real model call, "
            "exercising the rule without needing Claude model access.",
    run=run,
    cleanup=cleanup,
)
