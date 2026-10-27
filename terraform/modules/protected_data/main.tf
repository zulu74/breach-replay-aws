# The "crown jewels" bucket, built so that the KFC/Yum! ransomware and Microsoft 38 TB
# patterns fail against it. The attack harness only ever targets this bucket.

data "aws_caller_identity" "current" {}

resource "aws_kms_key" "data" {
  description             = "${var.prefix} protected data"
  enable_key_rotation     = true
  deletion_window_in_days = 7
}

#checkov:skip=CKV_AWS_18:Access logging omitted: object-level events already go to CloudTrail.
#checkov:skip=CKV2_AWS_62:Event notifications not needed.
#checkov:skip=CKV_AWS_144:Cross-region replication out of scope for the sandbox.
resource "aws_s3_bucket" "protected" {
  bucket              = "${var.prefix}-protected-${data.aws_caller_identity.current.account_id}"
  object_lock_enabled = true
  force_destroy       = true

  tags = {
    "breach-replay" = "canary" # the harness refuses to touch any bucket without this tag
  }
}

resource "aws_s3_bucket_public_access_block" "protected" {
  bucket                  = aws_s3_bucket.protected.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "protected" {
  bucket = aws_s3_bucket.protected.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "protected" {
  bucket = aws_s3_bucket.protected.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "protected" {
  bucket = aws_s3_bucket.protected.id

  rule {
    default_retention {
      mode = "GOVERNANCE"
      days = var.object_lock_retention_days
    }
  }

  depends_on = [aws_s3_bucket_versioning.protected]
}

resource "aws_s3_bucket_server_side_encryption_configuration" "protected" {
  bucket = aws_s3_bucket.protected.id

  rule {
    bucket_key_enabled = true

    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.data.arn
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "protected" {
  bucket = aws_s3_bucket.protected.id

  rule {
    id     = "housekeeping"
    status = "Enabled"

    filter {}

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  depends_on = [aws_s3_bucket_versioning.protected]
}

data "aws_iam_policy_document" "protected" {
  # Microsoft 38 TB lesson: a shared link must be short-lived. Requests whose signature is
  # older than 5 minutes (a presigned URL left in a repo) are refused.
  statement {
    sid       = "DenyOldSignatures"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.protected.arn, "${aws_s3_bucket.protected.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "NumericGreaterThan"
      variable = "s3:signatureAge"
      values   = ["300000"]
    }
  }

  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.protected.arn, "${aws_s3_bucket.protected.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }

  # KFC/Yum! lesson: the ransomware move is "delete or overwrite the recoverable copies".
  # Nobody but break-glass may bypass retention or hard-delete a version.
  dynamic "statement" {
    for_each = length(var.break_glass_role_arns) > 0 ? [1] : []

    content {
      sid       = "OnlyBreakGlassMayBypassRetention"
      effect    = "Deny"
      actions   = ["s3:BypassGovernanceRetention", "s3:PutObjectRetention", "s3:PutBucketObjectLockConfiguration"]
      resources = [aws_s3_bucket.protected.arn, "${aws_s3_bucket.protected.arn}/*"]

      principals {
        type        = "*"
        identifiers = ["*"]
      }

      condition {
        test     = "ArnNotEquals"
        variable = "aws:PrincipalArn"
        values   = var.break_glass_role_arns
      }
    }
  }
}

resource "aws_s3_bucket_policy" "protected" {
  bucket = aws_s3_bucket.protected.id
  policy = data.aws_iam_policy_document.protected.json

  depends_on = [aws_s3_bucket_public_access_block.protected]
}
