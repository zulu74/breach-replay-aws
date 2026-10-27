"""Capital One (2019): stolen EC2 instance-role credentials, used to list and copy S3 data.

Replaying the real technique would mean actually exfiltrating IMDS credentials from a
live EC2 instance and calling AWS from outside it — not something to automate against
your own account. Instead this uses GuardDuty's own supported testing hook,
`CreateSampleFindings`, which makes GuardDuty emit a real finding of the exact type the
pipeline watches for. Everything downstream — EventBridge, the detector, the AI triage,
the REVOKE_ROLE_SESSIONS containment — runs for real against that real finding.
"""
from __future__ import annotations

from attacks.base import Scenario, ScenarioContext

FINDING_TYPE = "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS"


def run(ctx: ScenarioContext) -> dict:
    gd = ctx.clients["guardduty"]
    detectors = gd.list_detectors().get("DetectorIds", [])
    if not detectors:
        return {"outcome": "skipped", "notes": ["No GuardDuty detector found. Set create_guardduty_detector = true and re-apply."]}
    detector_id = detectors[0]
    ctx.state["detector_id"] = detector_id
    gd.create_sample_findings(DetectorId=detector_id, FindingTypes=[FINDING_TYPE])
    return {"notes": [f"Asked GuardDuty detector {detector_id} for a sample "
                      f"{FINDING_TYPE} finding (official AWS testing hook)."]}


def cleanup(ctx: ScenarioContext) -> None:
    pass  # sample findings expire on their own; nothing was created outside GuardDuty


SCENARIO = Scenario(
    id="capital-one-imds-credential-exfil",
    title="Instance role credentials used from outside AWS",
    cases=("capital-one-2019",),
    detection_key="IMDS_CREDENTIAL_EXFIL",
    engine="guardduty-sample",
    level="official-test-hook",
    summary="Triggers a real GuardDuty finding of the exact type Capital One's attacker would "
            "have produced, via AWS's own sample-finding API.",
    run=run,
    cleanup=cleanup,
)
