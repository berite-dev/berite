// Test cases for berite.kotlin.weak-cipher (opengrep --test). AGPL-3.0, see LICENSE.
package demo

import javax.crypto.*
import javax.crypto.spec.*

class Crypto {
    fun run(key: ByteArray) {
        // ruleid: berite.kotlin.weak-cipher
        val a = Cipher.getInstance("DES/CBC/PKCS5Padding")
        // ruleid: berite.kotlin.weak-cipher
        val b = Cipher.getInstance("AES")
        // ruleid: berite.kotlin.weak-cipher
        val c = Cipher.getInstance("AES/ECB/PKCS5Padding")
        // ok: berite.kotlin.weak-cipher
        val e = Cipher.getInstance("AES/GCM/NoPadding")
        // ok: berite.kotlin.weak-cipher
        val f = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
        // ok: berite.kotlin.weak-cipher
        val s = SecretKeySpec(key, "AES")
        // ruleid: berite.kotlin.weak-cipher
        val t = SecretKeySpec(key, "DESede")
    }
}
