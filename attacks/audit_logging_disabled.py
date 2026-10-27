"""Storm-0558 (2023): the CSRB's central finding was that the intrusion went undetected by
the provider — a customer found it instead. The one control that story argues hardest for
is: audit logging must never silently go dark.

Real action: calls StopLogging on the account's REAL CloudTrail trail (deployed by the
`baseline` module) for a few seconds, then lets the pipeline notice and restart it via
RESTORE_CLOUDTRAIL_LOGGING. This briefly stops logging in the sandbox account — acceptable
in a throwaway sandbox, never in a production one.
"""
from __future__ import annotations

from attacks.base import Scenario, ScenarioContext


def run(ctx: ScenarioContext) -> dict:
    ct = ctx.clients["cloudtrail"]
    trails = ct.describe_trails(trailNameList=[], includeShadowTrails=False).get("trailList", [])
    mine = [t for t in trails if ctx.env.prefix in t.get("Name", "")]
    if not mine:
        return {"outcome": "skipped", "notes": ["No trail with the expected name prefix found."]}
    trail_arn = mine[0]["TrailARN"]
    ctx.state["trail_arn"] = trail_arn
    ct.stop_logging(Name=trail_arn)
    return {"notes": [f"Called StopLogging on {trail_arn}. The responder is expected to call "
                      "StartLogging back on within its containment window."],
            "extras": {"trail_arn": trail_arn}}


def cleanup(ctx: ScenarioContext) -> None:
    trail_arn = ctx.state.get("trail_arn")
    if not trail_arn:
        return
    ct = ctx.clients["cloudtrail"]
    status = ct.get_trail_status(Name=trail_arn)
    if not status.get("IsLogging"):
        ct.start_logging(Name=trail_arn)  # safety net if the pipeline didn't already do it


SCENARIO = Scenario(
    id="defense-evasion-cloudtrail-stop",
    title="CloudTrail logging stopped",
    cases=("microsoft-storm-0558-2023",),
    detection_key="AUDIT_LOGGING_DISABLED",
    engine="live-api",
    level="real-action",
    summary="Stops the account's real CloudTrail trail briefly, then checks that the "
            "pipeline restarted it on its own.",
    run=run,
    cleanup=cleanup,
)
