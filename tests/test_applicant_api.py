"""McHire-style IDOR: prove the reference API is immune and that the test would catch a vulnerable one."""
import json

import boto3
import pytest

from applicant_api import handler as fixed

TENANT_A, TENANT_B = "tenant-a", "tenant-b"
A_LEAD = "11111111-aaaa-4aaa-aaaa-111111111111"
B_LEAD = "22222222-bbbb-4bbb-bbbb-222222222222"


@pytest.fixture
def tbl(aws):
    ddb = boto3.resource("dynamodb")
    t = ddb.create_table(TableName="applicants",
                         KeySchema=[{"AttributeName": "tenant_id", "KeyType": "HASH"}, {"AttributeName": "lead_id", "KeyType": "RANGE"}],
                         AttributeDefinitions=[{"AttributeName": "tenant_id", "AttributeType": "S"}, {"AttributeName": "lead_id", "AttributeType": "S"}],
                         BillingMode="PAY_PER_REQUEST")
    t.put_item(Item={"tenant_id": TENANT_A, "lead_id": A_LEAD, "status": "new", "role_applied": "crew", "auth_token": "SECRET-A", "chat": "private"})
    t.put_item(Item={"tenant_id": TENANT_B, "lead_id": B_LEAD, "status": "new", "role_applied": "manager", "auth_token": "SECRET-B", "chat": "private"})
    return t


def req(tenant, lead_id):
    claims = {"sub": "user-1"}
    if tenant:
        claims["custom:tenant_id"] = tenant
    return {"requestContext": {"authorizer": {"jwt": {"claims": claims}}}, "pathParameters": {"lead_id": lead_id}}


def vulnerable_handler(event, context, table):
    """What McHire effectively did: trust the ID in the URL, look it up globally, return everything."""
    lead_id = event["pathParameters"]["lead_id"]
    hits = [i for i in table.scan()["Items"] if i["lead_id"] == lead_id]
    return {"statusCode": 200, "body": json.dumps(hits[0], default=str)} if hits else {"statusCode": 404, "body": "{}"}


def test_vulnerable_pattern_leaks_other_tenants_data(tbl):
    out = vulnerable_handler(req(TENANT_A, B_LEAD), None, tbl)
    assert out["statusCode"] == 200 and "SECRET-B" in out["body"]  # the bug we are guarding against


def test_fixed_handler_blocks_cross_tenant_read(tbl):
    out = fixed.lambda_handler(req(TENANT_A, B_LEAD), None, table=tbl)
    assert out["statusCode"] == 404 and "SECRET" not in out["body"]


def test_not_yours_and_nonexistent_are_indistinguishable(tbl):
    other = fixed.lambda_handler(req(TENANT_A, B_LEAD), None, table=tbl)
    none = fixed.lambda_handler(req(TENANT_A, "99999999-cccc-4ccc-cccc-999999999999"), None, table=tbl)
    assert other["statusCode"] == none["statusCode"] == 404 and other["body"] == none["body"]


def test_own_record_returned_without_tokens_or_transcript(tbl):
    out = fixed.lambda_handler(req(TENANT_A, A_LEAD), None, table=tbl)
    body = json.loads(out["body"])
    assert out["statusCode"] == 200 and body["role_applied"] == "crew"
    assert "auth_token" not in body and "chat" not in body


def test_missing_tenant_claim_is_unauthorised(tbl):
    assert fixed.lambda_handler(req(None, A_LEAD), None, table=tbl)["statusCode"] == 401


@pytest.mark.parametrize("bad", ["1", "2", "123456", "../../etc/passwd", "a" * 200, ""])
def test_sequential_or_malformed_ids_are_rejected(tbl, bad):
    assert fixed.lambda_handler(req(TENANT_A, bad), None, table=tbl)["statusCode"] == 400


def test_enumeration_attempt_emits_metric(tbl, capsys):
    fixed.lambda_handler(req(TENANT_A, B_LEAD), None, table=tbl)
    assert "LeadNotFound" in capsys.readouterr().out
