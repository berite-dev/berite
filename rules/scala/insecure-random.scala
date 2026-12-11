// Test cases for berite.scala.insecure-random (opengrep --test). AGPL-3.0, see LICENSE.
package demo

import java.security.SecureRandom
import scala.util.Random

class Tokens {
  private val secure = new Random(new SecureRandom())

  def reset(): String = {
    // ruleid: berite.scala.insecure-random
    val resetToken = Random.alphanumeric.take(32).mkString
    // ruleid: berite.scala.insecure-random
    val smsCode = (100000 + Random.nextInt(900000)).toString
    // ok: berite.scala.insecure-random
    val csrf = secure.alphanumeric.take(32).mkString
    // ok: berite.scala.insecure-random
    val delay = Random.nextInt(100)
    resetToken
  }

  // ruleid: berite.scala.insecure-random
  def generateSessionId(): String = Random.nextLong().toHexString

  // ok: berite.scala.insecure-random
  def pickColor(): String = Random.shuffle(List("red", "blue")).head
}
