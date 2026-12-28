# pipeline.tf
# IAM role that GitHub Actions assumes (OIDC, no stored keys) to run
# `terraform apply` for main.tf, on pushes to nimbuskart/photo-service main.
#
# Assumptions to check before the first run:
# - The account already has the GitHub OIDC provider
#   (token.actions.githubusercontent.com). Pass its ARN in github_oidc_provider_arn.
# - Terraform state is stored somewhere the pipeline can reach. main.tf has no
#   backend block, so that is configured separately. If state moves to S3, the
#   pipeline role needs access to the state bucket, which this file does not grant.
# - Pull request plans will not match this trust policy. Only pushes to main can assume the role.
# - An administrator applies changes to this file. The pipeline can read the
#   pipeline role and the app permissions boundary, but cannot change them.

variable "github_oidc_provider_arn" {
  type        = string
  description = "ARN of the account's GitHub OIDC provider, e.g. arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
}

variable "github_repo" {
  type    = string
  default = "nimbuskart/photo-service"
}

variable "github_branch" {
  type    = string
  default = "main"
}

data "aws_caller_identity" "current" {}

locals {
  account_id      = data.aws_caller_identity.current.account_id
  pipeline_role   = "arn:aws:iam::${local.account_id}:role/${var.name_prefix}-pipeline"
  app_role_arn    = "arn:aws:iam::${local.account_id}:role/${var.name_prefix}-app"
  app_profile_arn = "arn:aws:iam::${local.account_id}:instance-profile/${var.name_prefix}-app"
  bucket_arn      = "arn:aws:s3:::${var.bucket_name}"
  vpc_arn         = "arn:aws:ec2:${var.region}:${local.account_id}:vpc/${var.vpc_id}"
  sg_arn_any      = "arn:aws:ec2:${var.region}:${local.account_id}:security-group/*"
  sg_rule_arn_any = "arn:aws:ec2:${var.region}:${local.account_id}:security-group-rule/*"
}

# The most the app role can ever do, whatever inline policy is written on it
data "aws_iam_policy_document" "app_boundary" {
  statement {
    actions   = ["s3:GetObject", "s3:PutObject"]
    resources = ["${local.bucket_arn}/*"]
  }
}

resource "aws_iam_policy" "app_boundary" {
  name   = "${var.name_prefix}-app-boundary"
  policy = data.aws_iam_policy_document.app_boundary.json
}

# Who may assume the role: GitHub Actions jobs running on main in this repo only
data "aws_iam_policy_document" "pipeline_assume" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [var.github_oidc_provider_arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${var.github_repo}:ref:refs/heads/${var.github_branch}"]
    }
  }
}

# What terraform apply may do. Scoped to the names this stack creates.
data "aws_iam_policy_document" "pipeline_terraform" {
  # S3: the photo bucket itself (bucket-level actions only, no object access)
  statement {
    sid       = "PhotoBucket"
    actions   = ["s3:*"]
    resources = [local.bucket_arn]
  }

  # IAM: create the app role and write its inline policy, only while the
  # role carries the permissions boundary
  statement {
    sid = "AppRoleBounded"
    actions = [
      "iam:CreateRole",
      "iam:PutRolePolicy",
    ]
    resources = [local.app_role_arn]

    condition {
      test     = "StringEquals"
      variable = "iam:PermissionsBoundary"
      values   = [aws_iam_policy.app_boundary.arn]
    }
  }

  # IAM: the rest of the app role's management
  statement {
    sid = "AppRoleManage"
    actions = [
      "iam:GetRole",
      "iam:UpdateRole",
      "iam:UpdateAssumeRolePolicy",
      "iam:DeleteRole",
      "iam:TagRole",
      "iam:UntagRole",
      "iam:ListRoleTags",
      "iam:ListRolePolicies",
      "iam:ListAttachedRolePolicies",
      "iam:ListInstanceProfilesForRole",
      "iam:GetRolePolicy",
      "iam:DeleteRolePolicy",
      "iam:PassRole",
    ]
    resources = [local.app_role_arn]
  }

  statement {
    sid = "AppInstanceProfileManage"
    actions = [
      "iam:CreateInstanceProfile",
      "iam:GetInstanceProfile",
      "iam:DeleteInstanceProfile",
      "iam:AddRoleToInstanceProfile",
      "iam:RemoveRoleFromInstanceProfile",
      "iam:TagInstanceProfile",
      "iam:UntagInstanceProfile",
      "iam:ListInstanceProfileTags",
    ]
    resources = [local.app_profile_arn]
  }

  # IAM: read-only on the boundary, so terraform can refresh it
  statement {
    sid = "AppBoundaryReadOnly"
    actions = [
      "iam:GetPolicy",
      "iam:GetPolicyVersion",
    ]
    resources = [aws_iam_policy.app_boundary.arn]
  }

  # IAM: read-only on this pipeline role, so terraform can refresh its own state.
  # No write access to itself, and no managed-policy attach, so the role cannot
  # widen its own permissions.
  statement {
    sid = "PipelineRoleReadOnly"
    actions = [
      "iam:GetRole",
      "iam:GetRolePolicy",
      "iam:ListRolePolicies",
      "iam:ListAttachedRolePolicies",
      "iam:ListInstanceProfilesForRole",
      "iam:ListRoleTags",
    ]
    resources = [local.pipeline_role]
  }

  # EC2: read calls used during refresh and plan
  statement {
    sid = "Ec2Describe"
    actions = [
      "ec2:DescribeSecurityGroups",
      "ec2:DescribeSecurityGroupRules",
      "ec2:DescribeVpcs",
    ]
    resources = ["*"]
  }

  # EC2: create security groups, only inside the target VPC
  statement {
    sid       = "Ec2CreateSecurityGroup"
    actions   = ["ec2:CreateSecurityGroup"]
    resources = [local.vpc_arn, local.sg_arn_any]
  }

  statement {
    sid       = "Ec2TagSecurityGroup"
    actions   = ["ec2:CreateTags", "ec2:DeleteTags"]
    resources = [local.sg_arn_any]
  }

  # EC2: change and delete security groups and their rules.
  # AWS cannot restrict these by VPC on existing groups, so the resource is
  # all security groups in the region. Tighten later with a tag condition if needed.
  statement {
    sid = "Ec2ManageSecurityGroupRules"
    actions = [
      "ec2:AuthorizeSecurityGroupIngress",
      "ec2:AuthorizeSecurityGroupEgress",
      "ec2:RevokeSecurityGroupIngress",
      "ec2:RevokeSecurityGroupEgress",
      "ec2:ModifySecurityGroupRules",
      "ec2:UpdateSecurityGroupRuleDescriptionsIngress",
      "ec2:UpdateSecurityGroupRuleDescriptionsEgress",
      "ec2:DeleteSecurityGroup",
    ]
    resources = [local.sg_arn_any]
  }

  # EC2: changing a rule in place is also checked against the rule itself
  statement {
    sid       = "Ec2ModifySecurityGroupRule"
    actions   = ["ec2:ModifySecurityGroupRules"]
    resources = [local.sg_rule_arn_any]
  }
}

resource "aws_iam_role" "pipeline" {
  name               = "${var.name_prefix}-pipeline"
  assume_role_policy = data.aws_iam_policy_document.pipeline_assume.json
}

resource "aws_iam_role_policy" "pipeline" {
  name   = "terraform-photo-service"
  role   = aws_iam_role.pipeline.id
  policy = data.aws_iam_policy_document.pipeline_terraform.json
}

output "pipeline_role_arn" {
  description = "Set this as the role-to-assume in the GitHub Actions workflow."
  value       = aws_iam_role.pipeline.arn
}
