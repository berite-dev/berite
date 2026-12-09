data "aws_iam_policy_document" "admin" {
  statement {
    # ruleid: berite.terraform.iam-full-admin
    actions   = ["*"]
    resources = ["*"]
  }
}

data "aws_iam_policy_document" "guard" {
  statement {
    effect = "Deny"
    # ok: berite.terraform.iam-full-admin
    actions   = ["*"]
    resources = ["*"]
  }
  statement {
    # ok: berite.terraform.iam-full-admin
    actions   = ["s3:GetObject"]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "admin" {
  name = "admin"
  policy = jsonencode({
    Version = "2012-10-17"
    # ruleid: berite.terraform.iam-full-admin
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

resource "aws_iam_role_policy" "reader" {
  name = "reader"
  role = aws_iam_role.app.id
  policy = jsonencode({
    "Version" = "2012-10-17"
    "Statement" = [
      # ok: berite.terraform.iam-full-admin
      {
        "Effect"   = "Allow"
        "Action"   = ["s3:GetObject"]
        "Resource" = "*"
      },
      # ruleid: berite.terraform.iam-full-admin
      {
        "Effect"   = "Allow"
        "Action"   = ["*"]
        "Resource" = "*"
      },
      # ok: berite.terraform.iam-full-admin
      {
        "Effect"   = "Deny"
        "Action"   = "*"
        "Resource" = "*"
      },
    ]
  })
}
