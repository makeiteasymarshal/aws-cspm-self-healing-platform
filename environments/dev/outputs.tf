output "environment" {
  description = "Active deployment environment"
  value       = var.environment
}

output "kms_key_arn" {
  description = "Security KMS key ARN"
  value       = module.security_services.kms_key_arn
}

output "cloudtrail_bucket" {
  description = "CloudTrail S3 bucket name"
  value       = module.security_services.cloudtrail_bucket_name
}

output "audit_logs_bucket" {
  description = "Immutable remediation audit S3 bucket"
  value       = module.remediation_engine.audit_bucket_name
}

output "remediation_lambda_name" {
  description = "Self-healing Lambda function name"
  value       = module.remediation_engine.lambda_function_name
}

output "sns_alerts_topic_arn" {
  description = "SNS security alerts topic ARN"
  value       = module.remediation_engine.sns_topic_arn
}