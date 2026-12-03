module "security_services" {
  source = "../../modules/security-services"

  project_name                   = var.project_name
  environment                    = var.environment
  enable_account_level_detectors = var.enable_account_level_detectors
  guardduty_publishing_frequency = var.guardduty_publishing_frequency
}

module "remediation_engine" {
  source = "../../modules/remediation-engine"

  project_name       = var.project_name
  environment        = var.environment
  kms_key_arn        = module.security_services.kms_key_arn
  alert_email        = var.alert_email
  python_runtime     = var.python_runtime
  restricted_ports   = var.restricted_ports
  log_retention_days = var.log_retention_days
}