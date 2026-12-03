output "kms_key_arn" {
  description = "ARN of the security KMS key"
  value       = aws_kms_key.security.arn
}

output "kms_key_id" {
  description = "ID of the security KMS key"
  value       = aws_kms_key.security.key_id
}

output "cloudtrail_bucket_name" {
  description = "Name of the CloudTrail S3 bucket"
  value       = aws_s3_bucket.cloudtrail.id
}

output "guardduty_detector_id" {
  description = "GuardDuty detector ID if enabled"
  value       = var.enable_account_level_detectors ? aws_guardduty_detector.main[0].id : "disabled-in-this-env"
}