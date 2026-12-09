// Test cases for berite.kotlin.hardcoded-secret (opengrep --test). AGPL-3.0, see LICENSE.
package demo

import com.auth0.jwt.algorithms.Algorithm

object JwtConfig {
    // ruleid: berite.kotlin.hardcoded-secret
    const val JWT_SECRET = "s3cr3tK3yForSigningTokens2024"
    // ok: berite.kotlin.hardcoded-secret
    const val PASSWORD_FIELD = "password"
    // ok: berite.kotlin.hardcoded-secret
    val apiKey: String = System.getenv("API_KEY")
    // ok: berite.kotlin.hardcoded-secret
    val clientSecret = "change-me-in-production-1"

    // ruleid: berite.kotlin.hardcoded-secret
    val algorithm = Algorithm.HMAC256("topsecret")

    // ok: berite.kotlin.hardcoded-secret
    val fromEnv = Algorithm.HMAC256(System.getenv("JWT_KEY"))
}
