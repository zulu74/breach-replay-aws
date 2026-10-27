"""Microsoft AI research (2023): one over-permissive, long-lived grant exposed 38 TB.

Real action: creates a brand-new, empty, throwaway S3 bucket and attaches a bucket
policy granting s3:GetObject to an external AWS account — the same shape as the SAS
token, just IAM's equivalent of "anyone with this credential can read everything here."
REMOVE_EXTERNAL_BUCKET_GRANT strips that statement back out.
"""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from attacks.base import Scenario, ScenarioContext
from attacks.helpers import canary_name
from harness.common import STRATUS_ATTACKER_ACCOUNT


def run(ctx: ScenarioContext) -> dict:
    s3 = ctx.clients["s3"]
    region = ctx.env.region
    bucket = canary_name(ctx.env.prefix)
    ctx.state["bucket"] = bucket
    kwargs = {"Bucket": bucket}
    if region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**kwargs)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "breach-replay-canary", "Value": "true"}]})

    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "ExternalReadGrant", "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{STRATUS_ATTACKER_ACCOUNT}:root"},
            "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*",
        }],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
    return {"notes": [f"Granted s3:GetObject on {bucket} to external account {STRATUS_ATTACKER_ACCOUNT}."],
            "extras": {"canary_bucket": bucket}}


def cleanup(ctx: ScenarioContext) -> None:
    bucket = ctx.state.get("bucket")
    if not bucket:
        return
    s3 = ctx.clients["s3"]
    try:
        s3.delete_bucket_policy(Bucket=bucket)
    except ClientError:
        pass
    for _ in range(3):
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as e:
            if e.response["Error"]["Code"] == "BucketNotEmpty":
                objs = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
                if objs:
                    s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": o["Key"]} for o in objs]})
                time.sleep(2)
                continue
            raise


SCENARIO = Scenario(
    id="data-bucket-policy-external-grant",
    title="Bucket policy grants an external account read access",
    cases=("microsoft-ai-sas-2023",),
    detection_key="BUCKET_POLICY_EXTERNAL_GRANT",
    engine="live-api",
    level="real-action",
    summary="Creates a throwaway S3 bucket and grants a real bucket-policy statement to an "
            "external account, the IAM equivalent of the leaked 38 TB SAS token.",
    run=run,
    cleanup=cleanup,
)
