"""Turn "an attack happened" into numbers: time to detect, time to contain, what the AI said."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

from common.catalog import SCENARIOS
from harness import __version__
from harness.common import iso, mask, parse_iso

TERMINAL = {"SUCCEEDED", "FAILED", "PENDING_APPROVAL", "NOT_APPLICABLE"}
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def find_detection(store, key: str, since: datetime, match: Optional[Callable[[dict], bool]] = None,
                   lookback_minutes: int = 240) -> Optional[dict]:
    """Earliest detection of `key` created at or after `since` (and passing `match`)."""
    hits = []
    for d in store.recent(lookback_minutes, limit=100):
        if d.get("key") != key:
            continue
        when = parse_iso(d.get("detected_at", "")) or _EPOCH
        if when < since:
            continue
        if match and not match(d):
            continue
        hits.append((when, d))
    return min(hits, key=lambda t: t[0])[1] if hits else None


def wait_for_detection(store, key: str, since: datetime, timeout_s: float, poll_s: float = 10.0,
                       match=None, sleeper=time.sleep, clock=time.monotonic) -> Optional[dict]:
    deadline = clock() + timeout_s
    while True:
        det = find_detection(store, key, since, match)
        if det:
            return det
        if clock() >= deadline:
            return None
        sleeper(poll_s)


def wait_for_resolution(store, detection_id: str, timeout_s: float = 180.0, poll_s: float = 5.0,
                        sleeper=time.sleep, clock=time.monotonic) -> dict:
    """Wait until the responder has finished (contained, failed or parked for approval)."""
    deadline = clock() + timeout_s
    while True:
        det = store.get(detection_id) or {}
        if (det.get("remediation") or {}).get("status") in TERMINAL:
            return det
        if clock() >= deadline:
            return det
        sleeper(poll_s)


def _seconds(a: Optional[datetime], b: Optional[datetime]) -> Optional[float]:
    if not a or not b:
        return None
    return round((b - a).total_seconds(), 1)


def outcome_of(det: Optional[dict]) -> str:
    if not det:
        return "missed"
    status = (det.get("remediation") or {}).get("status")
    return {"SUCCEEDED": "contained", "PENDING_APPROVAL": "pending_approval",
            "FAILED": "containment_failed"}.get(status, "detected_only")


def build_result(scn, started: datetime, det: Optional[dict], info: dict, account: str, region: str) -> dict:
    """One JSON document per run. Never contains secrets; the account number is masked."""
    meta = SCENARIOS[scn.detection_key]
    rem = (det or {}).get("remediation") or {}
    ai = (det or {}).get("ai") or {}

    detected_at = parse_iso((det or {}).get("detected_at", ""))
    contained_at = parse_iso(rem.get("completed_at") or "") if rem.get("status") == "SUCCEEDED" else None
    # Prefer the AWS-side event time as "the attack happened" so a skewed laptop clock cannot distort results.
    ref = parse_iso((det or {}).get("event_time", "")) or started
    notes = list(info.get("notes", []))
    t_detect = _seconds(ref, detected_at)
    if t_detect is not None and t_detect < 0:
        t_detect = _seconds(started, detected_at)
        ref = started
        notes.append("event_time was after detection time (clock skew); measured from the harness clock instead")
    t_contain = _seconds(ref, contained_at)

    technique = ai.get("likely_mitre_technique") or ""
    result = {
        "schema": 1,
        "harness_version": __version__,
        "scenario": scn.id,
        "title": scn.title,
        "cases": list(scn.cases),
        "detection_key": scn.detection_key,
        "mitre_technique": meta["technique"],
        "engine": scn.engine,
        "evidence_level": scn.level,
        "started_at": iso(started),
        "detected_at": iso(detected_at) if detected_at else None,
        "contained_at": iso(contained_at) if contained_at else None,
        "time_to_detect_s": t_detect,
        "time_to_contain_s": t_contain,
        "outcome": info.get("outcome") or outcome_of(det),
        "detection_id": (det or {}).get("detection_id"),
        "containment_action": rem.get("action"),
        "ai": {
            "source": ai.get("source"),
            "verdict": ai.get("verdict"),
            "confidence": ai.get("confidence"),
            "technique": technique or None,
            "technique_matches_catalog": (technique == meta["technique"]) if technique else None,
            "summary": ai.get("analyst_summary"),
            "attack_chain": ai.get("attack_chain"),
        },
        "policy_notes": rem.get("policy_notes", []),
        "extras": info.get("extras", {}),
        "notes": notes,
        "account": mask(account),
        "region": region,
    }
    return result
