output "detections_table" {
  value = module.pipeline.table_name
}

output "detector_function" {
  value = module.pipeline.detector_name
}

output "responder_function" {
  value = module.pipeline.responder_name
}

output "protected_bucket" {
  value = module.protected_data.bucket_name
}

output "sns_topic_arn" {
  value = module.pipeline.sns_topic_arn
}

output "ai_triage_enabled" {
  value = var.bedrock_model_id != ""
}

output "applicant_api_url" {
  value = try(module.applicant_api[0].api_url, null)
}

output "guardrail_policy_ids" {
  value = try(module.guardrails[0].policy_ids, null)
}

output "harness_env" {
  description = "Paste into your shell before running the harness (python -m harness.runner)."
  value       = <<-EOT
    export AWS_REGION=${var.region}
    export BR_PREFIX=${var.prefix}
    export BR_SANDBOX_ACCOUNT=${data.aws_caller_identity.current.account_id}
    export BR_TABLE=${module.pipeline.table_name}
    export BR_DETECTOR=${module.pipeline.detector_name}
    export BR_RESPONDER=${module.pipeline.responder_name}
    export BR_CANARY_BUCKET=${module.protected_data.bucket_name}
    export BR_AI_ENABLED=${var.bedrock_model_id != "" ? "1" : "0"}
    export BR_BEDROCK_MODEL=${var.bedrock_model_id}
    export BR_API_URL=${try(module.applicant_api[0].api_url, "")}
    export BR_USER_POOL_ID=${try(module.applicant_api[0].user_pool_id, "")}
    export BR_CLIENT_ID=${try(module.applicant_api[0].client_id, "")}
    export BR_LEADS_TABLE=${try(module.applicant_api[0].table_name, "")}
    export BR_ENUM_ALARM=${try(module.applicant_api[0].alarm_name, "")}
  EOT
}
