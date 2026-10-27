"""Runtime configuration, read from Lambda environment variables."""
from __future__ import annotations

import os
from dataclasses import dataclass, field


def _csv(name: str, default: str = "") -> list[str]:
    return [p.strip() for p in os.environ.get(name, default).split(",") if p.strip()]


@dataclass
class Config:
    account_id: str = ""
    trusted_account_ids: set[str] = field(default_factory=set)
    # Events caused by our own automation must never trigger detections (loops).
    ignore_principal_substrings: list[str] = field(
        default_factory=lambda: ["breach-replay-responder", "breach-replay-detector"]
    )
    protected_buckets: set[str] = field(default_factory=set)
    mass_delete_threshold: int = 3
    approved_bedrock_substrings: list[str] = field(
        default_factory=lambda: ["breach-replay-responder"]
    )
    break_glass_arns: list[str] = field(default_factory=list)
    table_name: str = ""
    responder_arn: str = ""
    sns_topic_arn: str = ""
    bedrock_model_id: str = ""  # empty => AI layer off, deterministic triage only
    guardrail_id: str = ""
    guardrail_version: str = ""

    @classmethod
    def from_env(cls) -> "Config":
        acct = os.environ.get("ACCOUNT_ID", "")
        trusted = set(_csv("TRUSTED_ACCOUNT_IDS"))
        if acct:
            trusted.add(acct)
        return cls(
            account_id=acct,
            trusted_account_ids=trusted,
            ignore_principal_substrings=_csv(
                "IGNORE_PRINCIPAL_SUBSTRINGS", "breach-replay-responder,breach-replay-detector"
            ),
            protected_buckets=set(_csv("PROTECTED_BUCKETS")),
            mass_delete_threshold=int(os.environ.get("MASS_DELETE_THRESHOLD", "3")),
            approved_bedrock_substrings=_csv(
                "APPROVED_BEDROCK_PRINCIPALS", "breach-replay-responder"
            ),
            break_glass_arns=_csv("BREAK_GLASS_ARNS"),
            table_name=os.environ.get("TABLE_NAME", ""),
            responder_arn=os.environ.get("RESPONDER_ARN", ""),
            sns_topic_arn=os.environ.get("SNS_TOPIC_ARN", ""),
            bedrock_model_id=os.environ.get("BEDROCK_MODEL_ID", ""),
            guardrail_id=os.environ.get("GUARDRAIL_ID", ""),
            guardrail_version=os.environ.get("GUARDRAIL_VERSION", ""),
        )
