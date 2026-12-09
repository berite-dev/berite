// Test cases for berite.kotlin.weak-hash-secret (opengrep --test). AGPL-3.0, see LICENSE.
package demo

import java.security.MessageDigest

class Passwords {
    fun hashPassword(raw: String): String {
        // ruleid: berite.kotlin.weak-hash-secret
        val md = MessageDigest.getInstance("MD5")
        return md.digest(raw.toByteArray()).toHex()
    }

    fun store(u: User): String {
        // ruleid: berite.kotlin.weak-hash-secret
        val md = MessageDigest.getInstance("SHA-1")
        md.update(u.password.toByteArray())
        return md.digest().toHex()
    }

    fun etag(body: ByteArray): String {
        // ok: berite.kotlin.weak-hash-secret
        val md = MessageDigest.getInstance("MD5")
        return md.digest(body).toHex()
    }

    // ruleid: berite.kotlin.weak-hash-secret
    fun token(resetToken: String) = DigestUtils.md5Hex(resetToken)

    // ok: berite.kotlin.weak-hash-secret
    fun cacheKey(url: String) = DigestUtils.md5Hex(url)

    // ruleid: berite.kotlin.weak-hash-secret
    fun encoder(): PasswordEncoder = NoOpPasswordEncoder.getInstance()
}
