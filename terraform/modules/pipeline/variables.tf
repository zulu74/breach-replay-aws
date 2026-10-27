variable "prefix" {
  description = "Name prefix. Role names are <prefix>-detector and <prefix>-responder; the code ignores events from them so the pipeline cannot trigger itself."
  type        = string
}

variable "alert_email" {
  description = "Email for incident notifications. Empty = no subscription."
  type        = string
  default     = ""
}

variable "trusted_account_ids" {
  description = "Extra account IDs allowed in trust and bucket policies. The deploying account is always trusted."
  type        = list(string)
  default     = []
}

variable "break_glass_arns" {
  description = "Role ARNs exempt from the delete circuit breaker. The responder is also forbidden from modifying them."
  type        = list(string)
  default     = []
}

variable "protected_buckets" {
  description = "Buckets where a single delete is already a detection (everything else needs a burst)."
  type        = list(string)
  default     = []
}

variable "mass_delete_threshold" {
  description = "Deletes per minute on an unprotected bucket that count as ransomware-like."
  type        = number
  default     = 3
}

variable "bedrock_model_id" {
  description = "Bedrock model or inference-profile ID. Empty = AI triage off (deterministic only), and no Bedrock permissions are granted."
  type        = string
  default     = ""
}

variable "guardrail_id" {
  description = "Optional Bedrock Guardrail ID (prompt-attack filter) used in front of the model."
  type        = string
  default     = ""
}

variable "guardrail_version" {
  description = "Guardrail version. Ignored when guardrail_id is empty."
  type        = string
  default     = "DRAFT"
}

variable "log_retention_days" {
  description = "CloudWatch Logs retention for the Lambda functions."
  type        = number
  default     = 365
}

variable "lambda_zip_path" {
  description = "Path to the zip that holds src/."
  type        = string
}

variable "lambda_zip_hash" {
  description = "Base64 SHA-256 of the zip, so code changes redeploy the functions."
  type        = string
}
