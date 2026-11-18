// Test cases for berite.rust.tls-verify-disabled (opengrep --test). AGPL-3.0, see LICENSE.
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};

fn http_client(cfg: &Settings) -> reqwest::Client {
    // ruleid: berite.rust.tls-verify-disabled
    let c = reqwest::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
    // ruleid: berite.rust.tls-verify-disabled
    let c = reqwest::Client::builder().danger_accept_invalid_hostnames(true).build().unwrap();
    // ok: berite.rust.tls-verify-disabled
    let c = reqwest::Client::builder().danger_accept_invalid_certs(false).build().unwrap();
    // ok: berite.rust.tls-verify-disabled
    let c = reqwest::Client::builder().add_root_certificate(cfg.ca.clone()).build().unwrap();
    c
}

fn rustls_config(v: Arc<NoCheck>) -> rustls::ClientConfig {
    let mut cfg = rustls::ClientConfig::builder().with_root_certificates(roots()).with_no_client_auth();
    // ruleid: berite.rust.tls-verify-disabled
    cfg.dangerous().set_certificate_verifier(v);
    cfg
}

fn openssl_connector() -> SslConnector {
    let mut b = SslConnector::builder(SslMethod::tls()).unwrap();
    // ruleid: berite.rust.tls-verify-disabled
    b.set_verify(SslVerifyMode::NONE);
    // ok: berite.rust.tls-verify-disabled
    b.set_verify(SslVerifyMode::PEER);
    b.build()
}
