variable "aws_region" {
  description = "AWS region"
  type        = string
  default     = "ap-south-1"
}

variable "project_name" {
  description = "Project name prefix"
  type        = string
  default     = "cspm-self-healing"
}

variable "environment" {
  description = "Environment name (test, dev, prod)"
  type        = string
}

variable "alert_email" {
  description = "Email address for SNS security notifications"
  type        = string
}

variable "python_runtime" {
  description = "AWS Lambda Python runtime"
  type        = string
  default     = "python3.12"
}

variable "enable_account_level_detectors" {
  description = "Enable GuardDuty, Security Hub, and AWS Config Recorder"
  type        = bool
  default     = true
}

variable "guardduty_publishing_frequency" {
  description = "GuardDuty finding publishing frequency"
  type        = string
  default     = "FIFTEEN_MINUTES"
}

variable "restricted_ports" {
  description = "Ports restricted from 0.0.0.0/0 ingress"
  type        = list(number)
  default     = [22, 3389, 3306, 5432]
}

variable "log_retention_days" {
  description = "CloudWatch log retention in days"
  type        = number
  default     = 30
}