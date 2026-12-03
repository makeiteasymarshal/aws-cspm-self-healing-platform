data "github_repository" "this" {
  name = var.github_repo_name
}

data "github_user" "current" {
  username = var.github_owner
}

resource "github_repository_environment" "test" {
  repository  = data.github_repository.this.name
  environment = "test"
}

resource "github_repository_environment" "dev" {
  repository  = data.github_repository.this.name
  environment = "dev"
}

resource "github_repository_environment" "prod" {
  repository  = data.github_repository.this.name
  environment = "prod"

  reviewers {
    users = [tonumber(data.github_user.current.id)]
  }
}

resource "github_actions_secret" "aws_role_arn" {
  repository      = data.github_repository.this.name
  secret_name     = "AWS_ROLE_ARN"
  plaintext_value = aws_iam_role.github_actions.arn
}

resource "github_actions_secret" "tf_state_bucket" {
  repository      = data.github_repository.this.name
  secret_name     = "TF_STATE_BUCKET"
  plaintext_value = aws_s3_bucket.tf_state.id
}

resource "github_actions_variable" "aws_region" {
  repository    = data.github_repository.this.name
  variable_name = "AWS_REGION"
  value         = var.aws_region
}

resource "github_actions_variable" "terraform_version" {
  repository    = data.github_repository.this.name
  variable_name = "TERRAFORM_VERSION"
  value         = var.terraform_version
}

resource "github_actions_variable" "python_version" {
  repository    = data.github_repository.this.name
  variable_name = "PYTHON_VERSION"
  value         = var.python_version
}