"""Reference implementation: a job-applicant API that cannot suffer the McHire IDOR.

McHire (2025): changing a numeric `lead_id` in an API call returned other
people's chats and tokens. The root cause is *authorisation by identifier*:
the server trusted the ID in the URL and never asked "is this record yours?".

Controls demonstrated here:
  1. The tenant comes ONLY from the verified JWT (API Gateway authorizer), never from the request.
  2. DynamoDB key = (tenant_id, lead_id): a record outside your tenant is unreachable by construction.
  3. "Not yours" and "doesn't exist" return the same 404, so IDs cannot be probed.
  4. IDs are random, not sequential, and validated by pattern.
  5. Responses use a field allow-list: no tokens, no raw transcripts.
  6. Misses are emitted as a CloudWatch metric so enumeration trips an alarm.
"""
from __future__ import annotations

import json
import os
import re
import time

import boto3

LEAD_ID_RE = re.compile(r"^[A-Za-z0-9-]{16,64}$")
PUBLIC_FIELDS = ("lead_id", "status", "role_applied", "created_at")


def _resp(code: int, body: dict) -> dict:
    return {"statusCode": code, "headers": {"content-type": "application/json"}, "body": json.dumps(body)}


def _emit_miss_metric(sub: str) -> None:
    # CloudWatch Embedded Metric Format: one log line becomes a metric, no API call needed.
    print(json.dumps({
        "_aws": {"Timestamp": int(time.time() * 1000), "CloudWatchMetrics": [{
            "Namespace": "BreachReplay/ApplicantApi", "Dimensions": [["Service"]],
            "Metrics": [{"Name": "LeadNotFound", "Unit": "Count"}]}]},
        "Service": "applicant-api", "LeadNotFound": 1, "sub": sub[:64],
    }))


def lambda_handler(event, context, table=None):
    claims = (((event.get("requestContext") or {}).get("authorizer") or {}).get("jwt") or {}).get("claims") or {}
    tenant, sub = claims.get("custom:tenant_id"), claims.get("sub", "")
    if not tenant:
        return _resp(401, {"error": "unauthorized"})

    lead_id = (event.get("pathParameters") or {}).get("lead_id", "")
    if not LEAD_ID_RE.match(lead_id):
        return _resp(400, {"error": "bad request"})

    table = table or boto3.resource("dynamodb").Table(os.environ["TABLE_NAME"])
    item = table.get_item(Key={"tenant_id": tenant, "lead_id": lead_id}).get("Item")
    if not item:
        _emit_miss_metric(sub)
        return _resp(404, {"error": "not found"})
    return _resp(200, {k: item[k] for k in PUBLIC_FIELDS if k in item})
