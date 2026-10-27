"""Responder: AI triage + deterministic, reversible containment.

Invoked asynchronously by the detector with {"detection_id": "..."}, or by an
operator with {"approve": "<detection_id>"} to release a held action.
"""
from __future__ import annotations

import json
import logging

import boto3

from common.catalog import SCENARIOS
from common.config import Config
from common.store import DetectionStore, iso, utcnow
from responder import ai_triage, playbooks, safety

log = logging.getLogger()
log.setLevel(logging.INFO)


def build_clients(cfg: Config) -> dict:
    return {
        "iam": boto3.client("iam"),
        "s3": boto3.client("s3"),
        "cloudtrail": boto3.client("cloudtrail"),
        "sns": boto3.client("sns"),
        "bedrock": boto3.client("bedrock-runtime") if cfg.bedrock_model_id else None,
    }


def _notify(cfg: Config, c: dict, det: dict, rem: dict, ai: dict) -> None:
    if not cfg.sns_topic_arn or not c.get("sns"):
        return
    subject = f"[BreachReplay][{det['severity']}] {det['title']}"[:100]
    body = {
        "detection": det["key"], "principal": det["principal"], "resource": det["resource"],
        "mitre": f"{det['tactic']} / {det['technique']}",
        "response": rem["status"], "detail": rem.get("detail", ""),
        "ai_summary": ai.get("analyst_summary", ""), "ai_source": ai.get("source", ""),
        "proposed_additional_actions": rem.get("proposed_additional", []),
    }
    c["sns"].publish(TopicArn=cfg.sns_topic_arn, Subject=subject, Message=json.dumps(body, indent=2))


def _run(det: dict, action: str, c: dict, cfg: Config) -> dict:
    try:
        result = playbooks.PLAYBOOKS[action](det.get("evidence", {}), c, cfg)
    except Exception as exc:  # noqa: BLE001
        log.exception("playbook failed")
        result = playbooks._fail(action, f"{type(exc).__name__}: {exc}")
    return {
        "action": action,
        "status": "SUCCEEDED" if result["ok"] else "FAILED",
        "detail": result["detail"],
        "rollback": result.get("rollback"),
        "completed_at": iso(utcnow()),
    }


def process(detection_id: str, cfg: Config, store: DetectionStore, c: dict) -> dict:
    det = store.get(detection_id)
    if not det:
        raise LookupError(detection_id)
    related = [r for r in store.recent(60) if r.get("detection_id") != detection_id]

    ai = ai_triage.triage(det, related, cfg, c.get("bedrock"))
    decision = safety.decide(det["key"], ai)

    if decision.execute:
        rem = _run(det, decision.action, c, cfg)
    elif decision.pending_approval:
        rem = {"action": decision.action, "status": "PENDING_APPROVAL",
               "detail": "Awaiting human approval", "completed_at": None}
    else:
        rem = {"action": "NONE", "status": "NOT_APPLICABLE", "detail": "Notify only",
               "completed_at": iso(utcnow())}
    rem["proposed_additional"] = decision.proposed_additional
    rem["policy_notes"] = decision.notes

    store.update(detection_id, ai=ai, remediation=rem,
                 status="CONTAINED" if rem["status"] == "SUCCEEDED" else rem["status"])
    _notify(cfg, c, det, rem, ai)
    return rem


def approve(detection_id: str, cfg: Config, store: DetectionStore, c: dict) -> dict:
    det = store.get(detection_id)
    if not det:
        raise LookupError(detection_id)
    action = SCENARIOS[det["key"]]["action"]
    if det.get("remediation", {}).get("status") != "PENDING_APPROVAL":
        return {"status": "IGNORED", "detail": "nothing pending approval"}
    rem = _run(det, action, c, cfg)
    rem["approved"] = True
    store.update(detection_id, remediation=rem, status="CONTAINED" if rem["status"] == "SUCCEEDED" else "FAILED")
    return rem


def lambda_handler(event, context):
    cfg = Config.from_env()
    store = DetectionStore(cfg.table_name)
    c = build_clients(cfg)
    if "approve" in event:
        return approve(event["approve"], cfg, store, c)
    return process(event["detection_id"], cfg, store, c)
