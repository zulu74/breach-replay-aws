"""Yum! / KFC (2023): ransomware's defining move is destroying the recoverable copies.

Real action: writes a few disposable objects into the Terraform-managed protected bucket
(Object Lock + versioning already on) and deletes them. Because that bucket is listed in
`protected_buckets`, a single delete is already "ransomware pattern enough" to fire —
matching the lesson that on data you've decided matters, there is no safe threshold.
LOCK_BUCKET_DELETES then puts an explicit delete-deny on the bucket.

IMPORTANT: once that circuit breaker is in place, *nobody* can delete from this bucket —
including this cleanup step — unless `break_glass_role_arns` in terraform.tfvars includes
the identity you're running the harness as. Set that before running this scenario, or
plan to remove the breaker by hand afterwards (the harness tells you how if it can't).
"""
from __future__ import annotations

from botocore.exceptions import ClientError

from attacks.base import Scenario, ScenarioContext

PLAYBOOK_SID = "BreachReplayDeleteCircuitBreaker"


def run(ctx: ScenarioContext) -> dict:
    s3 = ctx.clients["s3"]
    bucket = ctx.env.canary_bucket
    if not bucket:
        return {"outcome": "skipped", "notes": ["BR_CANARY_BUCKET is not set."]}
    keys = [f"breach-replay/canary-{i}.txt" for i in range(3)]
    ctx.state["bucket"], ctx.state["keys"] = bucket, keys
    for k in keys:
        s3.put_object(Bucket=bucket, Key=k, Body=b"breach-replay canary object, safe to delete")
    s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": k} for k in keys]})
    return {"notes": [f"Wrote and deleted {len(keys)} canary objects in the protected bucket {bucket}."],
            "extras": {"bucket": bucket, "keys": keys}}


def cleanup(ctx: ScenarioContext) -> None:
    bucket, keys = ctx.state.get("bucket"), ctx.state.get("keys", [])
    if not bucket:
        return
    s3 = ctx.clients["s3"]
    # Remove the delete markers our own test deletes left behind, so the bucket is clean.
    try:
        versions = s3.list_object_versions(Bucket=bucket, Prefix="breach-replay/").get("DeleteMarkers", [])
        for v in versions:
            if v["Key"] in keys:
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    except ClientError as e:
        if e.response["Error"]["Code"] in ("AccessDenied", "AccessDeniedException"):
            print(f"[s3_mass_deletion] Could not clean up delete markers in {bucket}: access denied. "
                  f"This is LOCK_BUCKET_DELETES working as intended. Either add your identity to "
                  f"break_glass_role_arns and re-run cleanup, or remove bucket policy statement "
                  f"Sid={PLAYBOOK_SID!r} by hand: aws s3api get-bucket-policy --bucket {bucket}")
        else:
            raise


SCENARIO = Scenario(
    id="impact-s3-mass-deletion",
    title="Mass deletion on a protected bucket (ransomware pattern)",
    cases=("yum-kfc-2023",),
    detection_key="S3_MASS_DELETION",
    engine="live-api",
    level="real-action",
    summary="Writes and deletes real objects in the protected bucket, then checks the "
            "delete circuit breaker was applied.",
    run=run,
    cleanup=cleanup,
)
