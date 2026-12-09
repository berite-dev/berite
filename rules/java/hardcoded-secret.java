// Test cases for berite.java.hardcoded-secret (opengrep --test). AGPL-3.0, see LICENSE.
package demo;

import io.jsonwebtoken.*;
import javax.crypto.spec.SecretKeySpec;

class JwtConfig {
    // ruleid: berite.java.hardcoded-secret
    private static final String JWT_SECRET = "s3cr3tK3yForSigningTokens2024";
    // ok: berite.java.hardcoded-secret
    private static final String PASSWORD_FIELD = "password";
    // ok: berite.java.hardcoded-secret
    private String apiKey = System.getenv("API_KEY");
    // ok: berite.java.hardcoded-secret
    private String clientSecret = "change-me-in-production-1";

    String sign(Claims claims) {
        // ruleid: berite.java.hardcoded-secret
        return Jwts.builder().setClaims(claims).signWith(SignatureAlgorithm.HS256, "mySigningKey").compact();
    }

    Algorithm alg() {
        // ruleid: berite.java.hardcoded-secret
        return Algorithm.HMAC256("topsecret");
    }

    Algorithm fromEnv() {
        // ok: berite.java.hardcoded-secret
        return Algorithm.HMAC256(System.getenv("JWT_KEY"));
    }

    SecretKeySpec key() {
        // ruleid: berite.java.hardcoded-secret
        return new SecretKeySpec("0123456789abcdef".getBytes(), "HmacSHA256");
    }
}
