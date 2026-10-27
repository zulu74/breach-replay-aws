"""The safety layer around the AI.

Design rule: **the AI may raise, never lower.**
  * The *deterministic* catalog decides which containment runs and whether a
    human must approve it.
  * The AI's output is untrusted input: it is schema-validated, length-capped,
    and may only (a) add commentary and (b) *propose* extra allowlisted actions,
    which are queued for human approval and never auto-executed.
  * Nothing the AI says can cancel, delay or soften a containment action.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from common.catalog import SCENARIOS

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
VERDICTS = {"true_positive", "likely_benign", "needs_human"}


@dataclass(frozen=True)
class ActionSpec:
    name: str
    reversible: bool
    risk: str  # "low" | "high"


ACTIONS: dict[str, ActionSpec] = {
    "NONE": ActionSpec("NONE", True, "low"),
    "RESTORE_CLOUDTRAIL_LOGGING": ActionSpec("RESTORE_CLOUDTRAIL_LOGGING", True, "low"),
    "QUARANTINE_IAM_USER": ActionSpec("QUARANTINE_IAM_USER", True, "low"),
    "REVOKE_ROLE_SESSIONS": ActionSpec("REVOKE_ROLE_SESSIONS", True, "low"),
    "REMOVE_EXTERNAL_TRUST": ActionSpec("REMOVE_EXTERNAL_TRUST", True, "low"),
    "REMOVE_EXTERNAL_BUCKET_GRANT": ActionSpec("REMOVE_EXTERNAL_BUCKET_GRANT", True, "low"),
    "LOCK_BUCKET_DELETES": ActionSpec("LOCK_BUCKET_DELETES", True, "low"),
    "DENY_BEDROCK_ACCESS": ActionSpec("DENY_BEDROCK_ACCESS", True, "low"),
}


def clean_text(value, limit: int = 300) -> str:
    """Strip control characters and angle brackets (blocks tag break-out), cap length."""
    s = _CONTROL.sub(" ", str(value))
    s = s.replace("<", "(").replace(">", ")")
    s = re.sub(r"\s+", " ", s).strip()
    return s[:limit]


def sanitize_evidence(obj, depth: int = 0):
    """Recursively clean attacker-influenceable data before it reaches a prompt."""
    if depth > 4:
        return "..."
    if isinstance(obj, dict):
        return {clean_text(k, 60): sanitize_evidence(v, depth + 1) for k, v in list(obj.items())[:25]}
    if isinstance(obj, (list, tuple)):
        return [sanitize_evidence(v, depth + 1) for v in list(obj)[:20]]
    if isinstance(obj, (int, float, bool)) or obj is None:
        return obj
    return clean_text(obj, 200)


def validate_ai_output(raw) -> dict:
    """Return a clean dict or raise ValueError. Anything unexpected is rejected, not repaired."""
    if not isinstance(raw, dict):
        raise ValueError("AI output is not an object")
    verdict = raw.get("verdict")
    if verdict not in VERDICTS:
        raise ValueError(f"bad verdict: {verdict!r}")
    try:
        confidence = float(raw.get("confidence"))
    except (TypeError, ValueError):
        raise ValueError("bad confidence")
    if not 0.0 <= confidence <= 1.0:
        raise ValueError("confidence out of range")
    action = raw.get("recommended_action", "NONE")
    if action not in ACTIONS:
        raise ValueError(f"action not in allowlist: {action!r}")
    technique = raw.get("likely_mitre_technique", "")
    if technique and not _TECHNIQUE.match(str(technique)):
        raise ValueError("bad MITRE technique id")
    steps = raw.get("next_steps", [])
    if not isinstance(steps, list):
        raise ValueError("next_steps must be a list")
    return {
        "verdict": verdict,
        "confidence": round(confidence, 2),
        "attack_chain": clean_text(raw.get("attack_chain", ""), 400),
        "likely_mitre_technique": str(technique),
        "blast_radius": clean_text(raw.get("blast_radius", ""), 400),
        "recommended_action": action,
        "analyst_summary": clean_text(raw.get("analyst_summary", ""), 600),
        "next_steps": [clean_text(s, 160) for s in steps[:5]],
    }


@dataclass
class Decision:
    action: str
    execute: bool
    pending_approval: bool
    proposed_additional: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def decide(detection_key: str, ai: dict) -> Decision:
    meta = SCENARIOS[detection_key]
    action = meta["action"]
    approval = bool(meta["approval"])
    notes: list[str] = []
    proposed: list[str] = []

    rec = ai.get("recommended_action", "NONE")
    if rec not in ("NONE", action) and rec in ACTIONS:
        proposed.append(rec)  # queued for a human, never executed here
        notes.append(f"AI proposed extra action {rec}: queued for human approval")
    if ai.get("verdict") == "likely_benign":
        notes.append("AI judged this likely benign; deterministic response unchanged (AI cannot lower response)")
    if ai.get("verdict") == "needs_human":
        notes.append("AI escalated to a human analyst")

    return Decision(
        action=action,
        execute=(action != "NONE" and not approval),
        pending_approval=(action != "NONE" and approval),
        proposed_additional=proposed,
        notes=notes,
    )
