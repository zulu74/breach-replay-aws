output "table_name" {
  value = aws_dynamodb_table.detections.name
}

output "table_arn" {
  value = aws_dynamodb_table.detections.arn
}

output "detector_name" {
  value = aws_lambda_function.detector.function_name
}

output "responder_name" {
  value = aws_lambda_function.responder.function_name
}

output "responder_arn" {
  value = aws_lambda_function.responder.arn
}

output "sns_topic_arn" {
  value = aws_sns_topic.alerts.arn
}

output "kms_key_arn" {
  value = aws_kms_key.pipeline.arn
}
