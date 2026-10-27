"""CloudTrail-shaped EventBridge events, modelled on the samples in the Stratus Red Team docs."""
import json

ACCOUNT = "123456789012"
ATTACKER = "193672423079"
ADMIN = {"type": "IAMUser", "arn": f"arn:aws:iam::{ACCOUNT}:user/james", "userName": "james"}


def wrap(detail, source="aws.iam", dtype="AWS API Call via CloudTrail"):
    detail = {"eventID": "evt-" + detail.get("eventName", "x"), "eventTime": "2026-10-26T08:00:00Z",
              "recipientAccountId": ACCOUNT, "awsRegion": "us-east-1", "userIdentity": ADMIN, **detail}
    return {"id": "ev-1", "detail-type": dtype, "source": source, "account": ACCOUNT,
            "time": detail["eventTime"], "region": "us-east-1", "detail": detail}


def console_login(mfa="No", user_type="IAMUser", result="Success"):
    ui = {"type": user_type, "userName": "console-user", "arn": f"arn:aws:iam::{ACCOUNT}:user/console-user"}
    return wrap({"eventName": "ConsoleLogin", "eventSource": "signin.amazonaws.com", "userIdentity": ui,
                 "responseElements": {"ConsoleLogin": result}, "additionalEventData": {"MFAUsed": mfa},
                 "sourceIPAddress": "198.51.100.7"}, "aws.signin", "AWS Console Sign In via CloudTrail")


def attach_user_policy(policy="arn:aws:iam::aws:policy/AdministratorAccess", user="backdoor-user"):
    return wrap({"eventName": "AttachUserPolicy", "eventSource": "iam.amazonaws.com",
                 "requestParameters": {"userName": user, "policyArn": policy}})


def login_profile(target="svc-user", actor="james"):
    ev = wrap({"eventName": "CreateLoginProfile", "eventSource": "iam.amazonaws.com",
               "requestParameters": {"userName": target}})
    ev["detail"]["userIdentity"] = {"type": "IAMUser", "userName": actor,
                                    "arn": f"arn:aws:iam::{ACCOUNT}:user/{actor}"}
    return ev


def trust_policy(principal):
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"},
        {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]}


def update_trust(principal, role="web-role", as_string=True, quote=False):
    import urllib.parse
    doc = trust_policy(principal)
    payload = json.dumps(doc) if as_string else doc
    if quote and as_string:
        payload = urllib.parse.quote(payload)
    return wrap({"eventName": "UpdateAssumeRolePolicy", "eventSource": "iam.amazonaws.com",
                 "requestParameters": {"roleName": role, "policyDocument": payload}})


def put_bucket_policy(principal, bucket="data-bkt", condition=None):
    st = {"Effect": "Allow", "Principal": principal, "Action": ["s3:GetObject"],
          "Resource": [f"arn:aws:s3:::{bucket}/*"]}
    if condition:
        st["Condition"] = condition
    return wrap({"eventName": "PutBucketPolicy", "eventSource": "s3.amazonaws.com",
                 "requestParameters": {"bucketName": bucket,
                                       "bucketPolicy": {"Version": "2012-10-17", "Statement": [st]}}}, "aws.s3")


def stop_logging(name="trail-1", error=None):
    d = {"eventName": "StopLogging", "eventSource": "cloudtrail.amazonaws.com",
         "requestParameters": {"name": name}}
    if error:
        d["errorCode"] = error
    return wrap(d, "aws.cloudtrail")


def s3_delete(bucket="victim", name="DeleteObjects", principal=None):
    ev = wrap({"eventName": name, "eventSource": "s3.amazonaws.com", "eventCategory": "Data",
               "requestParameters": {"bucketName": bucket, "delete": ""}}, "aws.s3")
    if principal:
        ev["detail"]["userIdentity"] = {"type": "IAMUser", "arn": principal, "userName": "x"}
    return ev


def bedrock_invoke(arn=f"arn:aws:iam::{ACCOUNT}:user/james"):
    return wrap({"eventName": "InvokeModel", "eventSource": "bedrock.amazonaws.com",
                 "requestParameters": {"modelId": "anthropic.claude-test"},
                 "userIdentity": {"type": "IAMUser", "arn": arn, "userName": arn.split("/")[-1]}}, "aws.bedrock")


def guardduty(ftype="UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS", role="web-role"):
    return {"id": "gd-1", "detail-type": "GuardDuty Finding", "source": "aws.guardduty", "account": ACCOUNT,
            "time": "2026-10-26T08:00:05Z", "region": "us-east-1",
            "detail": {"id": "finding-1", "type": ftype, "severity": 8,
                       "service": {"eventFirstSeen": "2026-10-26T08:00:00Z"},
                       "resource": {"accessKeyDetails": {"userName": role, "principalId": "AROAXXX:i-0abc",
                                                         "userType": "AssumedRole"}}}}
