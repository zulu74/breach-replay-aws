variable "prefix" {
  type = string
}

variable "target_id" {
  description = "Organization root (r-xxxx), OU (ou-xxxx-xxxxxxxx) or account ID to attach the policies to."
  type        = string

  validation {
    condition     = length(var.target_id) > 0
    error_message = "Set org_guardrail_target_id when enable_org_guardrails is true."
  }
}

variable "responder_role" {
  description = "Name of the responder role the pipeline-protection policy shields."
  type        = string
}

variable "break_glass_arns" {
  description = "Roles exempt from the deny policies. Include the role that runs Terraform, or you will lock yourself out of changing the pipeline."
  type        = list(string)
  default     = []
}
