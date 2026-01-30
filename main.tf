provider "aws" {
  region = "us-east-1"
}

# Data sources to get Account ID and Region dynamically
data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

# ---S3 BUCKET (LOG STORAGE) ---

resource "aws_s3_bucket" "trail_bucket" {
  bucket_prefix = "security-trail-logs-"
  force_destroy = true 
}

resource "aws_s3_bucket_ownership_controls" "trail_ownership" {
  bucket = aws_s3_bucket.trail_bucket.id
  rule {
    object_ownership = "BucketOwnerPreferred"
  }
}

resource "aws_s3_bucket_acl" "trail_acl" {
  depends_on = [aws_s3_bucket_ownership_controls.trail_ownership]
  bucket     = aws_s3_bucket.trail_bucket.id
  acl        = "private"
}

resource "aws_s3_bucket_versioning" "trail_versioning" {
  bucket = aws_s3_bucket.trail_bucket.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "trail_encryption" {
  bucket = aws_s3_bucket.trail_bucket.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}


resource "aws_s3_bucket_lifecycle_configuration" "trail_lifecycle" {
  bucket = aws_s3_bucket.trail_bucket.id

  rule {
    id     = "expire-old-logs"
    status = "Enabled"

    expiration {
      days = 90
    }
    
    noncurrent_version_expiration {
      noncurrent_days = 30
    }
  }
}


resource "aws_s3_bucket_public_access_block" "trail_public_block" {
  bucket = aws_s3_bucket.trail_bucket.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}


resource "aws_s3_bucket_policy" "trail_policy" {
  bucket = aws_s3_bucket.trail_bucket.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AWSCloudTrailAclCheck"
        Effect = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action   = "s3:GetBucketAcl"
        Resource = aws_s3_bucket.trail_bucket.arn
        Condition = {
            StringEquals = {
                "aws:SourceAccount" = data.aws_caller_identity.current.account_id
            }
        }
      },
      {
        Sid    = "AWSCloudTrailWrite"
        Effect = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action   = "s3:PutObject"
        Resource = "${aws_s3_bucket.trail_bucket.arn}/AWSLogs/${data.aws_caller_identity.current.account_id}/*"
        Condition = {
          StringEquals = {
            "s3:x-amz-acl" = "bucket-owner-full-control"
            "aws:SourceAccount" = data.aws_caller_identity.current.account_id
          }
          ArnLike = {
             "aws:SourceArn" = "arn:aws:cloudtrail:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:trail/terraform-security-trail"
          }
        }
      }
    ]
  })
}

# --- 2. CLOUDTRAIL ---

resource "aws_cloudtrail" "main_trail" {
  name                          = "terraform-security-trail"
  s3_bucket_name                = aws_s3_bucket.trail_bucket.id
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_logging                = true
  enable_log_file_validation    = true
  
  depends_on = [aws_s3_bucket_policy.trail_policy]
}

# --- 3. LAMBDA & LOGGING ---

resource "aws_cloudwatch_log_group" "lambda_logs" {
  name              = "/aws/lambda/TerraformRootLoginSentinel"
  retention_in_days = 14
}

resource "aws_iam_role" "lambda_role" {
  name = "terraform_root_login_role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action = "sts:AssumeRole"
      Effect = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}


resource "aws_iam_role_policy" "lambda_policy" {
  name = "terraform_lambda_policy"
  role = aws_iam_role.lambda_role.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.lambda_logs.arn}:*"
      },
      {
        Effect = "Allow"
        Action = "sns:Publish"
        Resource = aws_sns_topic.alerts.arn
      }
    ]
  })
}

data "archive_file" "lambda_zip" {
  type        = "zip"
  source_file = "lambda_function.py"
  output_path = "lambda_function.zip"
}

resource "aws_lambda_function" "security_brain" {
  filename      = "lambda_function.zip"
  function_name = "TerraformRootLoginSentinel"
  role          = aws_iam_role.lambda_role.arn
  handler       = "lambda_function.lambda_handler"
  runtime       = "python3.12"
  source_code_hash = data.archive_file.lambda_zip.output_base64sha256
  environment {
    variables = {
      SNS_TOPIC_ARN = aws_sns_topic.alerts.arn
    }
  }
  depends_on = [aws_cloudwatch_log_group.lambda_logs]
}

# --- 4. EVENTBRIDGE & SNS ---

resource "aws_sns_topic" "alerts" {
  name = "terraform-root-login-alerts"
}

resource "aws_sns_topic_subscription" "email_target" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"

  endpoint  = "your-email@example.com"
}

resource "aws_cloudwatch_event_rule" "root_login_rule" {
  name        = "capture-root-login"
  description = "Capture Successful Root Login"

  event_pattern = jsonencode({
    "detail-type" = ["AWS Console Sign In via CloudTrail"]
    "source"      = ["aws.signin"]
    "detail" = {
      "eventName"   = ["ConsoleLogin"]
      "eventSource" = ["signin.amazonaws.com"]
      "userIdentity" = {
        "type" = ["Root"]
      }
      "responseElements" = {
        "ConsoleLogin" = ["Success"]
      }
    }
  })
}


resource "aws_cloudwatch_event_target" "lambda_target" {
  rule      = aws_cloudwatch_event_rule.root_login_rule.name
  target_id = "SendToLambda"
  arn       = aws_lambda_function.security_brain.arn
}

resource "aws_lambda_permission" "allow_cloudwatch" {
  statement_id  = "AllowExecutionFromCloudWatch"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.security_brain.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.root_login_rule.arn
}