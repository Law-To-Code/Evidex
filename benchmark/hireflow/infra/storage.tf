# CV bucket (made up). PLANTED: eu-gdpr/A32.
# The bucket is readable by anyone who knows an object's address.
resource "aws_s3_bucket" "cv_bucket" {
  bucket = "hireflow-cvs"
}

resource "aws_s3_bucket_acl" "cv_bucket" {
  bucket = aws_s3_bucket.cv_bucket.id
  acl    = "public-read"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "cv_bucket" {
  bucket = aws_s3_bucket.cv_bucket.id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "AES256" }
  }
}
