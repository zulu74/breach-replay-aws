"""EventBridge -> detections. Writes each detection to DynamoDB, then hands it to the responder."""
from __future__ import annotations

import json
import logging

import boto3

from common.config import Config
from common.store import DetectionStore
from detector import rules

log = logging.getLogger()
log.setLevel(logging.INFO)


def process(event: dict, cfg: Config, store: DetectionStore, invoke=None) -> list[str]:
    """Testable core. `invoke(detection_id)` triggers the responder."""
    ids: list[str] = []
    for det in rules.evaluate(event, cfg, bump=store.bump):
        if not store.claim(det["dedupe_key"], det["dedupe_ttl"]):
            log.info("duplicate suppressed: %s", det["dedupe_key"])
            continue
        det_id = store.put_detection(det)
        ids.append(det_id)
        log.info(json.dumps({"msg": "detection", "id": det_id, "key": det["key"],
                             "principal": det["principal"], "resource": det["resource"]}))
        if invoke:
            invoke(det_id)
    return ids


def lambda_handler(event, context):
    cfg = Config.from_env()
    store = DetectionStore(cfg.table_name)
    lam = boto3.client("lambda")

    def invoke(det_id: str) -> None:
        lam.invoke(FunctionName=cfg.responder_arn, InvocationType="Event",
                   Payload=json.dumps({"detection_id": det_id}).encode())

    ids = process(event, cfg, store, invoke)
    return {"detections": ids}
