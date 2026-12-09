// Test cases for berite.scala.hardcoded-secret (opengrep --test). AGPL-3.0, see LICENSE.
package demo

import pdi.jwt.{Jwt, JwtAlgorithm}

object JwtConfig {
  // ruleid: berite.scala.hardcoded-secret
  val jwtSecret = "s3cr3tK3yForSigningTokens2024"
  // ok: berite.scala.hardcoded-secret
  val passwordField = "password"
  // ok: berite.scala.hardcoded-secret
  val apiKey: String = sys.env("API_KEY")
  // ok: berite.scala.hardcoded-secret
  val clientSecret = "change-me-in-production-1"

  // ruleid: berite.scala.hardcoded-secret
  def sign(claim: String): String = Jwt.encode(claim, "topsecret", JwtAlgorithm.HS256)

  // ok: berite.scala.hardcoded-secret
  def signEnv(claim: String): String = Jwt.encode(claim, sys.env("JWT_KEY"), JwtAlgorithm.HS256)
}
