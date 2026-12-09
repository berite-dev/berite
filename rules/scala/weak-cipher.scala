// Test cases for berite.scala.weak-cipher (opengrep --test). AGPL-3.0, see LICENSE.
package demo

import javax.crypto._
import javax.crypto.spec._

class Crypto {
  def run(key: Array[Byte]): Unit = {
    // ruleid: berite.scala.weak-cipher
    val a = Cipher.getInstance("DES/CBC/PKCS5Padding")
    // ruleid: berite.scala.weak-cipher
    val b = Cipher.getInstance("AES")
    // ruleid: berite.scala.weak-cipher
    val c = Cipher.getInstance("AES/ECB/PKCS5Padding")
    // ok: berite.scala.weak-cipher
    val e = Cipher.getInstance("AES/GCM/NoPadding")
    // ok: berite.scala.weak-cipher
    val f = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
    // ok: berite.scala.weak-cipher
    val s = new SecretKeySpec(key, "AES")
    // ruleid: berite.scala.weak-cipher
    val t = new SecretKeySpec(key, "Blowfish")
  }
}
