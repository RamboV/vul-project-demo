# Intentionally misconfigured Terraform for Semgrep IaC rule testing.

provider "aws" {
  region = "us-east-1"
}

resource "aws_s3_bucket" "data" {
  bucket = "acme-app-data-bucket"
}

# Public read ACL on an S3 bucket
resource "aws_s3_bucket_acl" "data_acl" {
  bucket = aws_s3_bucket.data.id
  acl    = "public-read"
}

# Bucket with no encryption / no versioning configured

resource "aws_security_group" "wide_open" {
  name        = "wide-open-sg"
  description = "Allow SSH and DB from anywhere"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "main" {
  identifier          = "acme-db"
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  allocated_storage   = 20
  username            = "admin"
  password            = "SuperSecretP@ssw0rd!"   # hardcoded secret
  publicly_accessible = true                      # publicly exposed DB
  storage_encrypted   = false                      # unencrypted storage
  skip_final_snapshot = true
}

resource "aws_ebs_volume" "data" {
  availability_zone = "us-east-1a"
  size              = 40
  encrypted         = false   # unencrypted volume
}
