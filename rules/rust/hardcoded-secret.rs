// Test cases for berite.rust.hardcoded-secret (opengrep --test). AGPL-3.0, see LICENSE.
// The literals below are placeholders made for this test, not real keys.
use jsonwebtoken::{DecodingKey, EncodingKey};

// ruleid: berite.rust.hardcoded-secret
const JWT_SECRET: &str = "placeholder-not-a-real-key";
// ok: berite.rust.hardcoded-secret
const SECRET_HEADER: &str = "X-Signature";
// ok: berite.rust.hardcoded-secret
const API_KEY: &str = "";

fn keys(cfg: &Config) -> (EncodingKey, DecodingKey) {
    // ruleid: berite.rust.hardcoded-secret
    let enc = EncodingKey::from_secret(b"placeholder-signing-bytes");
    // ruleid: berite.rust.hardcoded-secret
    let dec = DecodingKey::from_secret("placeholder-signing-text".as_bytes());
    // ok: berite.rust.hardcoded-secret
    let dec = DecodingKey::from_secret(cfg.jwt_secret.as_bytes());
    (enc, dec)
}

fn webhook_mac(body: &[u8]) -> Vec<u8> {
    // ruleid: berite.rust.hardcoded-secret
    let mut mac = Hmac::<Sha256>::new_from_slice(b"placeholder-hmac-bytes").unwrap();
    mac.update(body);
    // ok: berite.rust.hardcoded-secret
    let password = std::env::var("APP_PASSWORD").unwrap();
    mac.finalize().into_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    // ok: berite.rust.hardcoded-secret
    const PASSWORD: &str = "placeholder-test-password";

    #[test]
    fn signs() {
        // ok: berite.rust.hardcoded-secret
        let k = EncodingKey::from_secret(b"placeholder-test-bytes");
    }
}
