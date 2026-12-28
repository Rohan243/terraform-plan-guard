# the app may write new permissions on any key
resource "aws_iam_role_policy" "today_only" {
  role = aws_iam_role.app.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["iam:PutRolePolicy", "iam:GetRole"], Resource = "arn:aws:iam::111122223333:role/*" }]
  })
}
