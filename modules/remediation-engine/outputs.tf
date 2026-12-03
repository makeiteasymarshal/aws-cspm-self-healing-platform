output "lambda_function_name" {
  description = "Name of the self-healing Lambda function"
  value       = aws_lambda_function.self_healing.function_name
}

output "lambda_function_arn" {
  description = "ARN of the self-healing Lambda function"
  value       = aws_lambda_function.self_healing.arn
}

output "audit_bucket_name" {
  description = "S3 bucket storing immutable JSON remediation logs"
  value       = aws_s3_bucket.audit_logs.id
}

output "sns_topic_arn" {
  description = "SNS Topic ARN for security alerts"
  value       = aws_sns_topic.security_alerts.arn
}