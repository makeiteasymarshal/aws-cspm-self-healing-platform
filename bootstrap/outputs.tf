output "state_bucket_name" {
  description = "Remote Terraform state S3 bucket"
  value       = aws_s3_bucket.tf_state.id
}

output "github_actions_role_arn" {
  description = "OIDC IAM role assumed by GitHub Actions"
  value       = aws_iam_role.github_actions.arn
}

output "configured_github_environments" {
  description = "GitHub Environments provisioned automatically"
  value = [
    github_repository_environment.test.environment,
    github_repository_environment.dev.environment,
    github_repository_environment.prod.environment
  ]
}