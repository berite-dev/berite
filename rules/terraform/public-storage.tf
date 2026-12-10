resource "aws_s3_bucket" "site" {
  bucket = "site-assets"
  # ruleid: berite.terraform.public-storage
  acl = "public-read"
}

resource "aws_s3_bucket_acl" "uploads" {
  bucket = aws_s3_bucket.uploads.id
  # ruleid: berite.terraform.public-storage
  acl = "public-read-write"
}

resource "aws_s3_bucket" "logs" {
  bucket = "app-logs"
  # ok: berite.terraform.public-storage
  acl = "private"
}

resource "google_storage_bucket_iam_member" "public" {
  bucket = google_storage_bucket.site.name
  role   = "roles/storage.objectViewer"
  # ruleid: berite.terraform.public-storage
  member = "allUsers"
}

resource "google_storage_bucket_iam_binding" "readers" {
  bucket = google_storage_bucket.site.name
  role   = "roles/storage.objectViewer"
  # ruleid: berite.terraform.public-storage
  members = ["user:ops@example.test", "allAuthenticatedUsers"]
}

resource "google_storage_bucket_iam_member" "team" {
  bucket = google_storage_bucket.site.name
  role   = "roles/storage.objectViewer"
  # ok: berite.terraform.public-storage
  member = "group:team@example.test"
}

resource "azurerm_storage_container" "media" {
  name                 = "media"
  storage_account_name = azurerm_storage_account.main.name
  # ruleid: berite.terraform.public-storage
  container_access_type = "blob"
}

resource "azurerm_storage_container" "backups" {
  name                 = "backups"
  storage_account_name = azurerm_storage_account.main.name
  # ok: berite.terraform.public-storage
  container_access_type = "private"
}

resource "azurerm_storage_account" "main" {
  name                     = "mainstore"
  resource_group_name      = "rg"
  location                 = "westeurope"
  account_tier             = "Standard"
  account_replication_type = "LRS"
  # ruleid: berite.terraform.public-storage
  allow_nested_items_to_be_public = true
}

resource "aws_cloudfront_distribution" "cdn" {
  # ok: berite.terraform.public-storage
  acl = "public-read"
}
