terraform {
  backend "s3" {
    key            = "dev/terraform.tfstate"
    region         = "ap-south-1"
    dynamodb_table = "cspm-self-healing-tflocks"
    encrypt        = true
  }
}