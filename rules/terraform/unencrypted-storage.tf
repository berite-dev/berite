# ruleid: berite.terraform.unencrypted-storage
resource "aws_ebs_volume" "data" {
  availability_zone = "eu-west-1a"
  size              = 100
}

resource "aws_ebs_volume" "scratch" {
  availability_zone = "eu-west-1a"
  size              = 10
  # ruleid: berite.terraform.unencrypted-storage
  encrypted = false
}

# ok: berite.terraform.unencrypted-storage
resource "aws_ebs_volume" "safe" {
  availability_zone = "eu-west-1a"
  size              = 10
  encrypted         = true
  kms_key_id        = aws_kms_key.ebs.arn
}

# ok: berite.terraform.unencrypted-storage
resource "aws_ebs_volume" "restored" {
  availability_zone = "eu-west-1a"
  snapshot_id       = aws_ebs_snapshot.enc.id
}

# ruleid: berite.terraform.unencrypted-storage
resource "aws_db_instance" "main" {
  engine         = "postgres"
  instance_class = "db.t4g.micro"
  username       = "app"
}

resource "aws_rds_cluster" "aurora" {
  engine = "aurora-postgresql"
  # ruleid: berite.terraform.unencrypted-storage
  storage_encrypted = false
}

# ok: berite.terraform.unencrypted-storage
resource "aws_db_instance" "replica" {
  replicate_source_db = aws_db_instance.main.identifier
  instance_class      = "db.t4g.micro"
}

# ok: berite.terraform.unencrypted-storage
resource "aws_db_instance" "enc" {
  engine            = "postgres"
  instance_class    = "db.t4g.micro"
  storage_encrypted = true
}

resource "aws_instance" "web" {
  ami           = "ami-12345678"
  instance_type = "t3.micro"
  root_block_device {
    # ruleid: berite.terraform.unencrypted-storage
    encrypted = false
  }
  ebs_block_device {
    device_name = "/dev/sdf"
    # ok: berite.terraform.unencrypted-storage
    encrypted = true
  }
}
