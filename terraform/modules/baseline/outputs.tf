output "trail_arn" {
  value = aws_cloudtrail.main.arn
}

output "log_bucket" {
  value = aws_s3_bucket.logs.id
}

output "require_mfa_group" {
  value = aws_iam_group.require_mfa.name
}
