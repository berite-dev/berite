// Test cases for berite.kotlin.insecure-random (opengrep --test). AGPL-3.0, see LICENSE.
package demo

import java.security.SecureRandom
import kotlin.random.Random

class Tokens {
    private val secure = SecureRandom()
    private val chars = ('a'..'z') + ('0'..'9')

    fun reset(u: User) {
        // ruleid: berite.kotlin.insecure-random
        val resetToken = (1..32).map { chars.random() }.joinToString("")
        // ruleid: berite.kotlin.insecure-random
        val smsCode = Random.nextInt(100000, 999999).toString()
        // ruleid: berite.kotlin.insecure-random
        u.apiKey = java.util.UUID(Random.nextLong(), Random.nextLong()).toString()
        // ok: berite.kotlin.insecure-random
        val csrf = (1..32).map { chars.random(secure.asKotlinRandom()) }.joinToString("")
        // ok: berite.kotlin.insecure-random
        val delay = Random.nextInt(100)
    }

    // ruleid: berite.kotlin.insecure-random
    fun generateSessionId() = Random.nextLong().toString(16)

    // ok: berite.kotlin.insecure-random
    fun pickColor() = listOf("red", "blue").random()
}
