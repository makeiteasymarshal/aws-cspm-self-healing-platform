variable "aws_region" {
  description = "AWS region for remote state and OIDC setup"
  type        = string
  default     = "ap-south-1"
}

variable "project_name" {
  description = "Project prefix"
  type        = string
  default     = "cspm-self-healing"
}

variable "github_owner" {
  description = "Your GitHub username or organization name"
  type        = string
}

variable "github_repo_name" {
  description = "Repository name only (without username)"
  type        = string
  default     = "aws-cspm-self-healing-platform"
}

variable "create_oidc_provider" {
  description = "Set false if GitHub OIDC provider already exists in your AWS account"
  type        = bool
  default     = true
}

variable "terraform_version" {
  description = "Centralized Terraform version injected into GitHub Actions"
  type        = string
  default     = "1.9.8"
}

variable "python_version" {
  description = "Centralized Python version injected into GitHub Actions"
  type        = string
  default     = "3.12"
}

variable "force_destroy_state" {
  description = "Allow destroying the state bucket during teardown"
  type        = bool
  default     = true
}