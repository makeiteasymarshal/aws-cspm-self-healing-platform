variable "project_name" {
  description = "Project prefix"
  type        = string
}

variable "environment" {
  description = "Deployment environment (test, dev, prod)"
  type        = string
}

variable "kms_key_arn" {
  description = "KMS key ARN for encrypting audit bucket, logs, and SNS"
  type        = string
}

variable "alert_email" {
  description = "Email address to receive SNS security remediation alerts"
  type        = string
}

variable "python_runtime" {
  description = "AWS Lambda Python runtime version"
  type        = string
  default     = "python3.12"
}

variable "restricted_ports" {
  description = "List of ports that must never be open to 0.0.0.0/0 or ::/0"
  type        = list(number)
  default     = [22, 3389, 3306, 5432]
}

variable "log_retention_days" {
  description = "CloudWatch Log Group retention in days"
  type        = number
  default     = 30
}