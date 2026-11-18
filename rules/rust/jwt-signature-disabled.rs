// Test cases for berite.rust.jwt-signature-disabled (opengrep --test). AGPL-3.0, see LICENSE.
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};

fn claims(token: &str, key: &DecodingKey) -> Claims {
    let mut v = Validation::new(Algorithm::HS256);
    // ruleid: berite.rust.jwt-signature-disabled
    v.insecure_disable_signature_validation();
    decode::<Claims>(token, key, &v).unwrap().claims
}

fn old_api(token: &str) -> Claims {
    // ruleid: berite.rust.jwt-signature-disabled
    jsonwebtoken::dangerous_insecure_decode::<Claims>(token).unwrap().claims
}

fn checked(token: &str, key: &DecodingKey) -> Claims {
    // ok: berite.rust.jwt-signature-disabled
    let h = decode_header(token).unwrap();
    // ok: berite.rust.jwt-signature-disabled
    decode::<Claims>(token, key, &Validation::new(h.alg)).unwrap().claims
}
