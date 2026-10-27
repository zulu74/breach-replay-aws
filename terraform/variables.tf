variable "region" {
  description = "Deploy region. Keep us-east-1: AWS delivers IAM, STS and console-sign-in events to EventBridge there."
  type        = string
  default     = "us-east-1"
}

variable "prefix" {
  description = "Name prefix. The responder/detector role names embed it so they can be excluded from detection (no feedback loops)."
  type        = string
  default     = "breach-replay"
}

variable "alert_email" {
  description = "Email for incident notifications (confirm the SNS subscription). Empty = no subscription."
  type        = string
  default     = ""
}

variable "trusted_account_ids" {
  description = "Extra AWS account IDs allowed in trust/bucket policies (partners, your other accounts). Your own account is always trusted."
  type        = list(string)
  default     = []
}

variable "break_glass_role_arns" {
  description = "Roles allowed to bypass delete protection on the protected bucket. Leave empty in a throw-away sandbox."
  type        = list(string)
  default     = []
}

variable "bedrock_model_id" {
  description = "Bedrock model or inference-profile ID for AI triage (find yours: aws bedrock list-inference-profiles). Empty = AI triage off, deterministic triage only. Model access must be enabled in the Bedrock console first."
  type        = string
  default     = ""
}

variable "object_lock_retention_days" {
  description = "Governance-mode retention on the protected bucket. Keep short in a sandbox; objects cannot be deleted until it expires."
  type        = number
  default     = 1
}

variable "enable_config" {
  description = "Create the AWS Config recorder, delivery channel and managed rules. Set false if Config is already enabled in the account."
  type        = bool
  default     = true
}

variable "enable_securityhub" {
  description = "Enable Security Hub with the AWS Foundational Security Best Practices standard. False if already enabled."
  type        = bool
  default     = true
}

variable "create_guardduty_detector" {
  description = "Create the GuardDuty detector. False if one already exists in this region (import it instead)."
  type        = bool
  default     = true
}

variable "enable_applicant_api" {
  description = "Deploy the McHire-style reference API (Cognito MFA + tenant-scoped authorisation)."
  type        = bool
  default     = true
}

variable "enable_org_guardrails" {
  description = "Create SCPs and an RCP in AWS Organizations. Needs the management account. Off for single-account sandboxes."
  type        = bool
  default     = false
}

variable "org_guardrail_target_id" {
  description = "Organization root, OU or account ID the guardrail policies attach to."
  type        = string
  default     = ""
}

variable "sandbox_account_id" {
  description = "Safety guard. If set, apply refuses to run unless the credentials belong to this 12-digit account. This stack contains attack tooling and an auto-remediator: only ever deploy it to a throw-away sandbox."
  type        = string
  default     = ""

  validation {
    condition     = var.sandbox_account_id == "" || can(regex("^[0-9]{12}$", var.sandbox_account_id))
    error_message = "sandbox_account_id must be a 12-digit AWS account ID."
  }
}
