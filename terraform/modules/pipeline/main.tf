# Detection and response pipeline.
#
#   CloudTrail / GuardDuty -> EventBridge -> detector Lambda -> DynamoDB
#                                                  |
#                                                  v (async)
#                                      responder Lambda: AI triage (Bedrock)
#                                      + deterministic, reversible containment
#
# The AI never decides what runs. See src/responder/safety.py.

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}
data "aws_partition" "current" {}

locals {
  account_id     = data.aws_caller_identity.current.account_id
  region         = data.aws_region.current.name
  partition      = data.aws_partition.current.partition
  detector_name  = "${var.prefix}-detector"
  responder_name = "${var.prefix}-responder"
  ai_enabled     = var.bedrock_model_id != ""

  # Shared by both functions (src/common/config.py reads these).
  common_env = {
    ACCOUNT_ID                  = local.account_id
    TRUSTED_ACCOUNT_IDS         = join(",", var.trusted_account_ids)
    BREAK_GLASS_ARNS            = join(",", var.break_glass_arns)
    IGNORE_PRINCIPAL_SUBSTRINGS = "${local.responder_name},${local.detector_name}"
    APPROVED_BEDROCK_PRINCIPALS = local.responder_name
    TABLE_NAME                  = aws_dynamodb_table.detections.name
  }
}

# ---------------------------------------------------------------------------
# Encryption key for everything the pipeline stores or publishes.
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "key" {
  statement {
    sid       = "AccountAdministration"
    actions   = ["kms:*"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.account_id}:root"]
    }
  }

  # CloudWatch alarms must be able to publish to the encrypted SNS topic.
  statement {
    sid       = "AlarmsMayPublishToEncryptedTopic"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey*"]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["cloudwatch.amazonaws.com"]
    }
  }

  statement {
    sid       = "LogGroupEncryption"
    actions   = ["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["logs.${local.region}.amazonaws.com"]
    }

    condition {
      test     = "ArnLike"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = ["arn:${local.partition}:logs:${local.region}:${local.account_id}:log-group:*"]
    }
  }
}

resource "aws_kms_key" "pipeline" {
  description             = "${var.prefix} pipeline data: detections table, alerts topic, Lambda environment, logs"
  enable_key_rotation     = true
  deletion_window_in_days = 7
  policy                  = data.aws_iam_policy_document.key.json
}

resource "aws_kms_alias" "pipeline" {
  name          = "alias/${var.prefix}-pipeline"
  target_key_id = aws_kms_key.pipeline.key_id
}

# ---------------------------------------------------------------------------
# Storage and messaging
# ---------------------------------------------------------------------------
resource "aws_dynamodb_table" "detections" {
  name         = "${var.prefix}-detections"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "detection_id"

  attribute {
    name = "detection_id"
    type = "S"
  }

  attribute {
    name = "gsi_pk"
    type = "S"
  }

  attribute {
    name = "detected_at"
    type = "S"
  }

  # Sparse index: only detection items carry gsi_pk (see src/common/store.py).
  global_secondary_index {
    name            = "by_time"
    hash_key        = "gsi_pk"
    range_key       = "detected_at"
    projection_type = "ALL"
  }

  ttl {
    attribute_name = "expires_at"
    enabled        = true
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.pipeline.arn
  }
}

resource "aws_sns_topic" "alerts" {
  name              = "${var.prefix}-alerts"
  kms_master_key_id = aws_kms_key.pipeline.id
}

data "aws_iam_policy_document" "alerts_topic" {
  statement {
    sid       = "OwnerAccount"
    actions   = ["sns:Publish", "sns:Subscribe", "sns:GetTopicAttributes", "sns:SetTopicAttributes", "sns:ListSubscriptionsByTopic"]
    resources = [aws_sns_topic.alerts.arn]

    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.account_id}:root"]
    }
  }

  statement {
    sid       = "AlarmsInThisAccount"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]

    principals {
      type        = "Service"
      identifiers = ["cloudwatch.amazonaws.com"]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:${local.partition}:cloudwatch:${local.region}:${local.account_id}:alarm:*"]
    }
  }
}

resource "aws_sns_topic_policy" "alerts" {
  arn    = aws_sns_topic.alerts.arn
  policy = data.aws_iam_policy_document.alerts_topic.json
}

resource "aws_sns_topic_subscription" "email" {
  count = var.alert_email != "" ? 1 : 0

  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# Failed async invocations land here, and an alarm tells a human the pipeline is broken.
resource "aws_sqs_queue" "dlq" {
  name                      = "${var.prefix}-dlq"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true
}

resource "aws_cloudwatch_metric_alarm" "dlq_not_empty" {
  alarm_name          = "${var.prefix}-pipeline-dlq-not-empty"
  alarm_description   = "A detection or response failed to process. The pipeline is not protecting you until this is cleared."
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateNumberOfMessagesVisible"
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]

  dimensions = {
    QueueName = aws_sqs_queue.dlq.name
  }
}

# ---------------------------------------------------------------------------
# Logs
# ---------------------------------------------------------------------------
resource "aws_cloudwatch_log_group" "detector" {
  name              = "/aws/lambda/${local.detector_name}"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.pipeline.arn
}

resource "aws_cloudwatch_log_group" "responder" {
  name              = "/aws/lambda/${local.responder_name}"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.pipeline.arn
}

# ---------------------------------------------------------------------------
# IAM: detector (read-only + hand-off)
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "detector" {
  name               = local.detector_name
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "detector" {
  statement {
    sid       = "WriteOwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.detector.arn}:*"]
  }

  statement {
    sid       = "Tracing"
    actions   = ["xray:PutTraceSegments", "xray:PutTelemetryRecords"]
    resources = ["*"]
  }

  statement {
    sid       = "DetectionsTable"
    actions   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:Query"]
    resources = [aws_dynamodb_table.detections.arn, "${aws_dynamodb_table.detections.arn}/index/by_time"]
  }

  statement {
    sid       = "HandOffToResponder"
    actions   = ["lambda:InvokeFunction"]
    resources = [aws_lambda_function.responder.arn]
  }

  statement {
    sid       = "DeadLetter"
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.dlq.arn]
  }

  statement {
    sid       = "UseOwnKey"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"]
    resources = [aws_kms_key.pipeline.arn]
  }
}

resource "aws_iam_role_policy" "detector" {
  name   = "detector"
  role   = aws_iam_role.detector.id
  policy = data.aws_iam_policy_document.detector.json
}

# ---------------------------------------------------------------------------
# IAM: responder (the powerful one, so it is fenced in)
# ---------------------------------------------------------------------------
resource "aws_iam_role" "responder" {
  name               = local.responder_name
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "responder" {
  statement {
    sid       = "WriteOwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.responder.arn}:*"]
  }

  statement {
    sid       = "Tracing"
    actions   = ["xray:PutTraceSegments", "xray:PutTelemetryRecords"]
    resources = ["*"]
  }

  statement {
    sid       = "DetectionsTable"
    actions   = ["dynamodb:GetItem", "dynamodb:UpdateItem", "dynamodb:Query"]
    resources = [aws_dynamodb_table.detections.arn, "${aws_dynamodb_table.detections.arn}/index/by_time"]
  }

  statement {
    sid       = "Notify"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }

  statement {
    sid       = "DeadLetter"
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.dlq.arn]
  }

  statement {
    sid       = "UseOwnKey"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"]
    resources = [aws_kms_key.pipeline.arn]
  }

  # --- containment playbooks (src/responder/playbooks.py) ---
  statement {
    sid = "ContainIdentities"
    actions = [
      "iam:PutUserPolicy",
      "iam:PutRolePolicy",
      "iam:GetRole",
      "iam:UpdateAssumeRolePolicy",
    ]
    resources = [
      "arn:${local.partition}:iam::${local.account_id}:user/*",
      "arn:${local.partition}:iam::${local.account_id}:role/*",
    ]
  }

  statement {
    sid       = "ContainBuckets"
    actions   = ["s3:GetBucketPolicy", "s3:PutBucketPolicy", "s3:DeleteBucketPolicy"]
    resources = ["arn:${local.partition}:s3:::*"]
  }

  statement {
    sid       = "RestoreAuditLogging"
    actions   = ["cloudtrail:StartLogging", "cloudtrail:GetTrailStatus"]
    resources = ["arn:${local.partition}:cloudtrail:*:${local.account_id}:trail/*"]
  }

  # A compromised or confused responder must not be able to lock out its own
  # control plane or the humans who can undo it.
  statement {
    sid     = "NeverTouchTheControlPlane"
    effect  = "Deny"
    actions = ["iam:PutUserPolicy", "iam:PutRolePolicy", "iam:UpdateAssumeRolePolicy"]
    resources = concat(
      [
        "arn:${local.partition}:iam::${local.account_id}:role/${local.responder_name}",
        "arn:${local.partition}:iam::${local.account_id}:role/${local.detector_name}",
      ],
      var.break_glass_arns,
    )
  }

  dynamic "statement" {
    for_each = local.ai_enabled ? [1] : []

    content {
      sid     = "InvokeTriageModelOnly"
      actions = ["bedrock:InvokeModel"]
      resources = [
        "arn:${local.partition}:bedrock:*::foundation-model/*",
        "arn:${local.partition}:bedrock:*:${local.account_id}:inference-profile/*",
      ]
    }
  }

  dynamic "statement" {
    for_each = local.ai_enabled && var.guardrail_id != "" ? [1] : []

    content {
      sid       = "ApplyGuardrail"
      actions   = ["bedrock:ApplyGuardrail"]
      resources = ["arn:${local.partition}:bedrock:${local.region}:${local.account_id}:guardrail/${var.guardrail_id}"]
    }
  }
}

resource "aws_iam_role_policy" "responder" {
  name   = "responder"
  role   = aws_iam_role.responder.id
  policy = data.aws_iam_policy_document.responder.json
}

# ---------------------------------------------------------------------------
# Functions
# ---------------------------------------------------------------------------
resource "aws_lambda_function" "responder" {
  function_name    = local.responder_name
  role             = aws_iam_role.responder.arn
  runtime          = "python3.12"
  handler          = "responder.handler.lambda_handler"
  filename         = var.lambda_zip_path
  source_code_hash = var.lambda_zip_hash
  timeout          = 120
  memory_size      = 256
  kms_key_arn      = aws_kms_key.pipeline.arn

  environment {
    variables = merge(local.common_env, {
      SNS_TOPIC_ARN     = aws_sns_topic.alerts.arn
      BEDROCK_MODEL_ID  = var.bedrock_model_id
      GUARDRAIL_ID      = var.guardrail_id
      GUARDRAIL_VERSION = var.guardrail_version
    })
  }

  dead_letter_config {
    target_arn = aws_sqs_queue.dlq.arn
  }

  tracing_config {
    mode = "Active"
  }

  depends_on = [aws_cloudwatch_log_group.responder, aws_iam_role_policy.responder]
}

resource "aws_lambda_function" "detector" {
  function_name    = local.detector_name
  role             = aws_iam_role.detector.arn
  runtime          = "python3.12"
  handler          = "detector.handler.lambda_handler"
  filename         = var.lambda_zip_path
  source_code_hash = var.lambda_zip_hash
  timeout          = 30
  memory_size      = 256
  kms_key_arn      = aws_kms_key.pipeline.arn

  environment {
    variables = merge(local.common_env, {
      RESPONDER_ARN         = aws_lambda_function.responder.arn
      PROTECTED_BUCKETS     = join(",", var.protected_buckets)
      MASS_DELETE_THRESHOLD = tostring(var.mass_delete_threshold)
    })
  }

  dead_letter_config {
    target_arn = aws_sqs_queue.dlq.arn
  }

  tracing_config {
    mode = "Active"
  }

  depends_on = [aws_cloudwatch_log_group.detector, aws_iam_role_policy.detector]
}

# ---------------------------------------------------------------------------
# EventBridge: coarse filters only. Precise logic lives in src/detector/rules.py
# where it is unit-tested. IAM, STS and sign-in events are delivered to
# us-east-1 only, which is why this stack defaults to that region.
# ---------------------------------------------------------------------------
locals {
  event_rules = {
    control-plane = {
      description = "IAM, sign-in, bucket-policy and audit-log API calls"
      pattern = {
        source        = ["aws.iam", "aws.signin", "aws.s3", "aws.cloudtrail"]
        "detail-type" = ["AWS API Call via CloudTrail", "AWS Console Sign In via CloudTrail"]
        detail = {
          eventName = [
            "ConsoleLogin",
            "AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy",
            "CreateLoginProfile", "UpdateLoginProfile",
            "UpdateAssumeRolePolicy", "CreateRole",
            "PutBucketPolicy",
            "StopLogging", "DeleteTrail",
          ]
        }
      }
    }
    s3-deletes = {
      description = "S3 object deletions (CloudTrail data events): ransomware pattern"
      pattern = {
        source        = ["aws.s3"]
        "detail-type" = ["AWS API Call via CloudTrail"]
        detail        = { eventName = ["DeleteObject", "DeleteObjects"] }
      }
    }
    bedrock-invocations = {
      description = "Bedrock model invocations: LLMjacking pattern"
      pattern = {
        source        = ["aws.bedrock"]
        "detail-type" = ["AWS API Call via CloudTrail"]
        detail        = { eventName = ["InvokeModel", "InvokeModelWithResponseStream", "Converse", "ConverseStream"] }
      }
    }
    guardduty-credential-exfil = {
      description = "GuardDuty: instance credentials used from outside AWS"
      pattern = {
        source        = ["aws.guardduty"]
        "detail-type" = ["GuardDuty Finding"]
        detail        = { type = [{ prefix = "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration" }] }
      }
    }
  }
}

resource "aws_cloudwatch_event_rule" "detect" {
  for_each = local.event_rules

  name          = "${var.prefix}-${each.key}"
  description   = each.value.description
  event_pattern = jsonencode(each.value.pattern)
}

resource "aws_cloudwatch_event_target" "detector" {
  for_each = local.event_rules

  rule      = aws_cloudwatch_event_rule.detect[each.key].name
  target_id = "detector"
  arn       = aws_lambda_function.detector.arn

  retry_policy {
    maximum_event_age_in_seconds = 3600
    maximum_retry_attempts       = 5
  }
}

resource "aws_lambda_permission" "events" {
  for_each = local.event_rules

  statement_id  = "AllowEventBridge-${each.key}"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.detector.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.detect[each.key].arn
}
