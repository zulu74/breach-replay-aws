provider "aws" {
  region = var.region

  default_tags {
    tags = {
      Project   = "breach-replay"
      ManagedBy = "terraform"
    }
  }
}

data "aws_caller_identity" "current" {}

# Refuse to deploy into the wrong account.
resource "terraform_data" "account_guard" {
  lifecycle {
    precondition {
      condition     = var.sandbox_account_id == "" || data.aws_caller_identity.current.account_id == var.sandbox_account_id
      error_message = "These credentials belong to account ${data.aws_caller_identity.current.account_id}, not the sandbox account ${var.sandbox_account_id}. Refusing to deploy."
    }
  }
}

# One zip holds every Lambda handler; each function selects its own entry point.
data "archive_file" "lambda" {
  type        = "zip"
  source_dir  = "${path.root}/../src"
  output_path = "${path.root}/.build/lambda.zip"
  excludes    = ["**/__pycache__/**", "**/*.pyc"]
}

module "baseline" {
  depends_on = [terraform_data.account_guard]

  source = "./modules/baseline"

  prefix                    = var.prefix
  enable_config             = var.enable_config
  enable_securityhub        = var.enable_securityhub
  create_guardduty_detector = var.create_guardduty_detector
}

module "protected_data" {
  depends_on = [terraform_data.account_guard]

  source = "./modules/protected_data"

  prefix                     = var.prefix
  break_glass_role_arns      = var.break_glass_role_arns
  object_lock_retention_days = var.object_lock_retention_days
}

module "pipeline" {
  depends_on = [terraform_data.account_guard]

  source = "./modules/pipeline"

  prefix              = var.prefix
  alert_email         = var.alert_email
  trusted_account_ids = var.trusted_account_ids
  break_glass_arns    = var.break_glass_role_arns
  protected_buckets   = [module.protected_data.bucket_name]
  bedrock_model_id    = var.bedrock_model_id
  lambda_zip_path     = data.archive_file.lambda.output_path
  lambda_zip_hash     = data.archive_file.lambda.output_base64sha256
}

module "applicant_api" {
  depends_on = [terraform_data.account_guard]

  count  = var.enable_applicant_api ? 1 : 0
  source = "./modules/applicant_api"

  prefix          = var.prefix
  lambda_zip_path = data.archive_file.lambda.output_path
  lambda_zip_hash = data.archive_file.lambda.output_base64sha256
  alarm_topic_arn = module.pipeline.sns_topic_arn
}

module "guardrails" {
  depends_on = [terraform_data.account_guard]

  count  = var.enable_org_guardrails ? 1 : 0
  source = "./modules/guardrails"

  prefix           = var.prefix
  target_id        = var.org_guardrail_target_id
  responder_role   = "${var.prefix}-responder"
  break_glass_arns = var.break_glass_role_arns
}
