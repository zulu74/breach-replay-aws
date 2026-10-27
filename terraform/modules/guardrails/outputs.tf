output "policy_ids" {
  description = "Organizations policy IDs created by this module."
  value = merge(
    {
      protect_security_services = aws_organizations_policy.protect_security_services.id
      identity_hardening        = aws_organizations_policy.identity_hardening.id
      data_and_backups          = aws_organizations_policy.data_and_backups.id
      resource_perimeter        = aws_organizations_policy.resource_perimeter.id
    },
    { for k, v in aws_organizations_policy.protect_pipeline : "protect_pipeline" => v.id },
  )
}
