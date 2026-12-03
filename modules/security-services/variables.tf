variable "project_name" {
  description = "Project prefix"
  type        = string
}

variable "environment" {
  description = "Deployment environment (test, dev, prod)"
  type        = string
}

variable "enable_account_level_detectors" {
  description = "Enable account-level singletons (GuardDuty, Security Hub, Config Recorder, Default EBS Encryption)"
  type        = bool
  default     = true
}

variable "guardduty_publishing_frequency" {
  description = "GuardDuty finding publishing frequency"
  type        = string
  default     = "FIFTEEN_MINUTES"
}