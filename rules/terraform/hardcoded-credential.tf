provider "aws" {
  region = "eu-west-1"
  # ruleid: berite.terraform.hardcoded-credential
  access_key = "FAKEKEYFORTESTS1"
  # ok: berite.terraform.hardcoded-credential
  secret_key = var.aws_secret_key
}

resource "aws_db_instance" "main" {
  engine            = "postgres"
  instance_class    = "db.t4g.micro"
  storage_encrypted = true
  username          = "app"
  # ruleid: berite.terraform.hardcoded-credential
  password = "s3cretPassw0rd"
}

resource "azurerm_mssql_server" "db" {
  name                         = "db"
  administrator_login          = "dbadmin"
  # ok: berite.terraform.hardcoded-credential
  administrator_login_password = "${var.db_password}"
}

resource "aws_rds_cluster" "aurora" {
  engine            = "aurora-postgresql"
  storage_encrypted = true
  # ok: berite.terraform.hardcoded-credential
  master_password = "CHANGE_ME"
}

resource "aws_db_instance" "sample" {
  engine            = "mysql"
  instance_class    = "db.t4g.micro"
  storage_encrypted = true
  # ok: berite.terraform.hardcoded-credential
  password = "YOUR_DB_PASSWORD"
}

variable "db_password" {
  type      = string
  sensitive = true
}
