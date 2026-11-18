// Test cases for berite.rust.jwt-expiry-disabled (opengrep --test). AGPL-3.0, see LICENSE.
use jsonwebtoken::{Algorithm, Validation};

fn validation() -> Validation {
    let mut v = Validation::new(Algorithm::RS256);
    // ruleid: berite.rust.jwt-expiry-disabled
    v.validate_exp = false;
    // ok: berite.rust.jwt-expiry-disabled
    v.validate_exp = true;
    // ok: berite.rust.jwt-expiry-disabled
    v.leeway = 30;
    // ruleid: berite.rust.jwt-expiry-disabled
    v.required_spec_claims.remove("exp");
    v
}
