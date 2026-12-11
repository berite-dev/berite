resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.main.arn
  port              = 443
  protocol          = "HTTPS"
  # ruleid: berite.terraform.tls-below-1-2
  ssl_policy = "ELBSecurityPolicy-2016-08"
}

resource "aws_lb_listener" "modern" {
  load_balancer_arn = aws_lb.main.arn
  port              = 443
  protocol          = "HTTPS"
  # ok: berite.terraform.tls-below-1-2
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"
}

resource "aws_cloudfront_distribution" "cdn" {
  viewer_certificate {
    acm_certificate_arn = aws_acm_certificate.cdn.arn
    # ruleid: berite.terraform.tls-below-1-2
    minimum_protocol_version = "TLSv1"
  }
}

resource "aws_api_gateway_domain_name" "api" {
  domain_name = "api.example.test"
  # ruleid: berite.terraform.tls-below-1-2
  security_policy = "TLS_1_0"
}

resource "azurerm_storage_account" "main" {
  name = "mainstore"
  # ruleid: berite.terraform.tls-below-1-2
  min_tls_version = "TLS1_1"
}

resource "azurerm_mssql_server" "db" {
  name = "db"
  # ruleid: berite.terraform.tls-below-1-2
  minimum_tls_version = "1.0"
}

resource "azurerm_mssql_server" "db2" {
  name = "db2"
  # ok: berite.terraform.tls-below-1-2
  minimum_tls_version = "1.2"
}

resource "google_compute_ssl_policy" "legacy" {
  name = "legacy"
  # ruleid: berite.terraform.tls-below-1-2
  min_tls_version = "TLS_1_0"
}

resource "google_compute_backend_service" "api" {
  name = "api"
  # ok: berite.terraform.tls-below-1-2
  security_policy = "edge-policy"
}
