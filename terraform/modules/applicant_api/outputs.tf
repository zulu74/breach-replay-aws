output "api_url" {
  value = aws_apigatewayv2_stage.default.invoke_url
}

output "user_pool_id" {
  value = aws_cognito_user_pool.this.id
}

output "client_id" {
  value = aws_cognito_user_pool_client.this.id
}

output "table_name" {
  value = aws_dynamodb_table.leads.name
}

output "function_name" {
  value = aws_lambda_function.api.function_name
}

output "alarm_name" {
  value = aws_cloudwatch_metric_alarm.enumeration.alarm_name
}
