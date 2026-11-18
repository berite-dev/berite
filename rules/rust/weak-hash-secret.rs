// Test cases for berite.rust.weak-hash-secret (opengrep --test). AGPL-3.0, see LICENSE.
use md5::{Digest, Md5};
use sha1::Sha1;

fn store(user: &mut User, password: &str) {
    // ruleid: berite.rust.weak-hash-secret
    let digest = md5::compute(password.as_bytes());
    user.hash = format!("{:x}", digest);
    // ok: berite.rust.weak-hash-secret
    user.hash = argon2.hash_password(password.as_bytes(), &salt).unwrap().to_string();
}

fn api_token_digest(api_token: &[u8]) -> Vec<u8> {
    let mut h = Sha1::new();
    // ruleid: berite.rust.weak-hash-secret
    h.update(api_token);
    h.finalize().to_vec()
}

fn etag(body: &[u8]) -> String {
    // ok: berite.rust.weak-hash-secret
    hex::encode(Md5::digest(body))
    // a checksum of public content is not a secret
}

fn legacy(session_id: &str) -> Vec<u8> {
    // ruleid: berite.rust.weak-hash-secret
    openssl::hash::hash(MessageDigest::sha1(), session_id.as_bytes()).unwrap().to_vec()
}
