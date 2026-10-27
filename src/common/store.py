"""DynamoDB access for detections, de-duplication and rate counters.

One table, three item kinds:
  * detection items   (have gsi_pk="DET" so they appear in the by_time index)
  * dedupe items      (conditional put, TTL)
  * counter items     (atomic ADD, TTL)
Dedupe and counter items have no gsi_pk, so the index stays sparse and small.
"""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any, Optional

import boto3
from botocore.exceptions import ClientError

DETECTION_TTL_SECONDS = 30 * 24 * 3600


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def to_ddb(obj: Any) -> Any:
    """Round-trip through JSON so floats become Decimals (DynamoDB rejects floats)."""
    return json.loads(json.dumps(obj, default=str), parse_float=Decimal)


def from_ddb(obj: Any) -> Any:
    if isinstance(obj, list):
        return [from_ddb(x) for x in obj]
    if isinstance(obj, dict):
        return {k: from_ddb(v) for k, v in obj.items()}
    if isinstance(obj, Decimal):
        return int(obj) if obj == obj.to_integral_value() else float(obj)
    return obj


class DetectionStore:
    def __init__(self, table_name: str, resource=None):
        ddb = resource or boto3.resource("dynamodb")
        self.table = ddb.Table(table_name)

    # -- detections ---------------------------------------------------------
    def put_detection(self, det: dict) -> str:
        det_id = str(uuid.uuid4())
        now = utcnow()
        item = {
            **det,
            "detection_id": det_id,
            "gsi_pk": "DET",
            "detected_at": iso(now),
            "status": "OPEN",
            "expires_at": int(time.time()) + DETECTION_TTL_SECONDS,
        }
        self.table.put_item(Item=to_ddb(item))
        return det_id

    def get(self, detection_id: str) -> Optional[dict]:
        res = self.table.get_item(Key={"detection_id": detection_id})
        item = res.get("Item")
        return from_ddb(item) if item else None

    def update(self, detection_id: str, **attrs: Any) -> None:
        names = {f"#a{i}": k for i, k in enumerate(attrs)}
        values = {f":v{i}": to_ddb(v) for i, v in enumerate(attrs.values())}
        expr = "SET " + ", ".join(f"#a{i} = :v{i}" for i in range(len(attrs)))
        self.table.update_item(
            Key={"detection_id": detection_id},
            UpdateExpression=expr,
            ExpressionAttributeNames=names,
            ExpressionAttributeValues=values,
        )

    def recent(self, minutes: int = 60, limit: int = 50) -> list[dict]:
        since = iso(utcnow() - timedelta(minutes=minutes))
        res = self.table.query(
            IndexName="by_time",
            KeyConditionExpression="gsi_pk = :p AND detected_at >= :s",
            ExpressionAttributeValues={":p": "DET", ":s": since},
            ScanIndexForward=False,
            Limit=limit,
        )
        return [from_ddb(i) for i in res.get("Items", [])]

    # -- dedupe + counters --------------------------------------------------
    def claim(self, dedupe_key: str, ttl_seconds: int) -> bool:
        """True if this is the first time we've seen the key inside the TTL."""
        try:
            self.table.put_item(
                Item={
                    "detection_id": f"dedupe#{dedupe_key}",
                    "expires_at": int(time.time()) + ttl_seconds,
                },
                ConditionExpression="attribute_not_exists(detection_id)",
            )
            return True
        except ClientError as e:
            if e.response["Error"]["Code"] == "ConditionalCheckFailedException":
                return False
            raise

    def bump(self, counter_key: str, ttl_seconds: int) -> int:
        res = self.table.update_item(
            Key={"detection_id": f"counter#{counter_key}"},
            UpdateExpression="ADD n :one SET expires_at = :e",
            ExpressionAttributeValues={":one": 1, ":e": int(time.time()) + ttl_seconds},
            ReturnValues="UPDATED_NEW",
        )
        return int(res["Attributes"]["n"])
