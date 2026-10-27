# Organization guardrails: prevention that no single compromised admin can undo.
#
# Needs the AWS Organizations management account, and the policy types
# SERVICE_CONTROL_POLICY and RESOURCE_CONTROL_POLICY enabled on the root.
# Off by default: a single-account sandbox demonstrates detect-and-respond
# instead. Turn this on in a member-account test OU to replay the same attacks
# and watch the outcome change from "detected and contained" to "denied".
#
# Each policy is mapped to the breach that motivated it.

locals {
  # Everyone except break-glass is denied. With no break-glass roles the deny is absolute,
  # and the Condition key is left out entirely (an empty Condition object is not valid policy).
  exempt_condition = length(var.break_glass_arns) > 0 ? {
    ArnNotLike = { "aws:PrincipalARN" = var.break_glass_arns }
  } : {}
  exempt_statement = length(var.break_glass_arns) > 0 ? { Condition = local.exempt_condition } : {}
}

# Microsoft Storm-0558: the intrusion was found by a customer, not by the provider,
# because visibility was optional. Nobody gets to switch the lights off.
resource "aws_organizations_policy" "protect_security_services" {
  name        = "${var.prefix}-protect-security-services"
  description = "Nobody may stop or delete audit logging, GuardDuty, Config or Access Analyzer."
  type        = "SERVICE_CONTROL_POLICY"

  content = jsonencode({
    Version = "2012-10-17"
    Statement = [merge({
      Sid    = "DenyBlindingTheDefenders"
      Effect = "Deny"
      Action = [
        "cloudtrail:StopLogging",
        "cloudtrail:DeleteTrail",
        "cloudtrail:UpdateTrail",
        "cloudtrail:PutEventSelectors",
        "guardduty:DeleteDetector",
        "guardduty:DisassociateFromMasterAccount",
        "guardduty:DisassociateFromAdministratorAccount",
        "config:StopConfigurationRecorder",
        "config:DeleteConfigurationRecorder",
        "config:DeleteDeliveryChannel",
        "access-analyzer:DeleteAnalyzer",
        "securityhub:DisableSecurityHub",
      ]
      Resource = "*"
    }, local.exempt_statement)]
  })
}

# Midnight Blizzard + McDonald's + Capital One: weak identities and over-privilege.
resource "aws_organizations_policy" "identity_hardening" {
  name        = "${var.prefix}-identity-hardening"
  description = "No new console passwords, no self-granted admin, IMDSv2 only."
  type        = "SERVICE_CONTROL_POLICY"

  content = jsonencode({
    Version = "2012-10-17"
    Statement = [
      merge({
        Sid    = "DenyConsolePasswordsForIamUsers"
        Effect = "Deny"
        Action = [
          "iam:CreateLoginProfile",
          "iam:UpdateLoginProfile",
        ]
        Resource = "*"
      }, local.exempt_statement),
      {
        Sid      = "DenyGrantingAdministratorAccess"
        Effect   = "Deny"
        Action   = ["iam:AttachUserPolicy", "iam:AttachRolePolicy", "iam:AttachGroupPolicy"]
        Resource = "*"
        Condition = merge(local.exempt_condition, {
          ArnEquals = { "iam:PolicyARN" = "arn:aws:iam::aws:policy/AdministratorAccess" }
        })
      },
      {
        Sid      = "RequireImdsV2"
        Effect   = "Deny"
        Action   = "ec2:RunInstances"
        Resource = "arn:aws:ec2:*:*:instance/*"
        Condition = {
          StringNotEquals = { "ec2:MetadataHttpTokens" = "required" }
        }
      },
    ]
  })
}

# KFC / Yum!: ransomware needs to destroy or overwrite the recoverable copies.
resource "aws_organizations_policy" "data_and_backups" {
  name        = "${var.prefix}-data-and-backups"
  description = "Keep Block Public Access on and stop retention bypass."
  type        = "SERVICE_CONTROL_POLICY"

  content = jsonencode({
    Version = "2012-10-17"
    Statement = [
      merge({
        Sid    = "DenyWeakeningPublicAccessBlock"
        Effect = "Deny"
        Action = [
          "s3:PutAccountPublicAccessBlock",
          "s3:PutBucketPublicAccessBlock",
          "s3:DeletePublicAccessBlock",
        ]
        Resource = "*"
      }, local.exempt_statement),
      merge({
        Sid      = "DenyBypassingObjectLockRetention"
        Effect   = "Deny"
        Action   = ["s3:BypassGovernanceRetention", "s3:PutBucketObjectLockConfiguration"]
        Resource = "*"
      }, local.exempt_statement),
    ]
  })
}

# Shield the detector, responder and rules from tampering. Only created when a
# break-glass/deployer role exists, otherwise nobody could ever update them.
resource "aws_organizations_policy" "protect_pipeline" {
  count = length(var.break_glass_arns) > 0 ? 1 : 0

  name        = "${var.prefix}-protect-pipeline"
  description = "Only break-glass may change the detection and response pipeline."
  type        = "SERVICE_CONTROL_POLICY"

  content = jsonencode({
    Version = "2012-10-17"
    Statement = [merge({
      Sid    = "DenyTamperingWithThePipeline"
      Effect = "Deny"
      Action = [
        "iam:PutRolePolicy",
        "iam:DeleteRolePolicy",
        "iam:AttachRolePolicy",
        "iam:DetachRolePolicy",
        "iam:UpdateAssumeRolePolicy",
        "iam:DeleteRole",
        "lambda:UpdateFunctionCode",
        "lambda:UpdateFunctionConfiguration",
        "lambda:DeleteFunction",
        "events:DisableRule",
        "events:DeleteRule",
        "events:RemoveTargets",
      ]
      Resource = [
        "arn:aws:iam::*:role/${var.responder_role}",
        "arn:aws:iam::*:role/${var.prefix}-detector",
        "arn:aws:lambda:*:*:function:${var.responder_role}",
        "arn:aws:lambda:*:*:function:${var.prefix}-detector",
        "arn:aws:events:*:*:rule/${var.prefix}-*",
      ]
    }, local.exempt_statement)]
  })
}

# Microsoft 38 TB: a link that outlives its purpose. Resource control policies apply to
# the resource, so they hold even when the caller is outside your organization.
resource "aws_organizations_policy" "resource_perimeter" {
  name        = "${var.prefix}-resource-perimeter"
  description = "Cap presigned-URL lifetime at 10 minutes and require TLS on S3."
  type        = "RESOURCE_CONTROL_POLICY"

  content = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "CapPresignedUrlLifetime"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = "*"
        Condition = {
          NumericGreaterThan = { "s3:signatureAge" = "600000" }
        }
      },
      {
        Sid       = "RequireTls"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = "*"
        Condition = {
          BoolIfExists = { "aws:SecureTransport" = "false" }
        }
      },
    ]
  })
}

resource "aws_organizations_policy_attachment" "protect_security_services" {
  policy_id = aws_organizations_policy.protect_security_services.id
  target_id = var.target_id
}

resource "aws_organizations_policy_attachment" "identity_hardening" {
  policy_id = aws_organizations_policy.identity_hardening.id
  target_id = var.target_id
}

resource "aws_organizations_policy_attachment" "data_and_backups" {
  policy_id = aws_organizations_policy.data_and_backups.id
  target_id = var.target_id
}

resource "aws_organizations_policy_attachment" "protect_pipeline" {
  count = length(var.break_glass_arns) > 0 ? 1 : 0

  policy_id = aws_organizations_policy.protect_pipeline[0].id
  target_id = var.target_id
}

resource "aws_organizations_policy_attachment" "resource_perimeter" {
  policy_id = aws_organizations_policy.resource_perimeter.id
  target_id = var.target_id
}
