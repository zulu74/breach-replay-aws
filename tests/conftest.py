import os
import sys

import boto3
import pytest
from moto import mock_aws

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, ROOT)

ACCOUNT = "123456789012"
ATTACKER = "193672423079"  # the fictitious account Stratus Red Team uses


@pytest.fixture(autouse=True)
def _fake_aws_env(monkeypatch):
    for k, v in {"AWS_ACCESS_KEY_ID": "test", "AWS_SECRET_ACCESS_KEY": "test",
                 "AWS_DEFAULT_REGION": "us-east-1", "AWS_SESSION_TOKEN": "test"}.items():
        monkeypatch.setenv(k, v)


@pytest.fixture
def aws():
    with mock_aws():
        yield


@pytest.fixture
def table(aws):
    ddb = boto3.resource("dynamodb")
    ddb.create_table(
        TableName="det",
        KeySchema=[{"AttributeName": "detection_id", "KeyType": "HASH"}],
        AttributeDefinitions=[
            {"AttributeName": "detection_id", "AttributeType": "S"},
            {"AttributeName": "gsi_pk", "AttributeType": "S"},
            {"AttributeName": "detected_at", "AttributeType": "S"},
        ],
        GlobalSecondaryIndexes=[{
            "IndexName": "by_time",
            "KeySchema": [{"AttributeName": "gsi_pk", "KeyType": "HASH"},
                          {"AttributeName": "detected_at", "KeyType": "RANGE"}],
            "Projection": {"ProjectionType": "ALL"}}],
        BillingMode="PAY_PER_REQUEST",
    )
    return "det"


@pytest.fixture
def cfg():
    from common.config import Config
    return Config(account_id=ACCOUNT, trusted_account_ids={ACCOUNT}, table_name="det",
                  mass_delete_threshold=3)
