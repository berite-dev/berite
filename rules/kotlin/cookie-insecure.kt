// Test cases for berite.kotlin.cookie-insecure (opengrep --test). AGPL-3.0, see LICENSE.
package demo

import io.ktor.server.application.*
import io.ktor.server.sessions.*

fun Application.sessions() {
    install(Sessions) {
        cookie<UserSession>("SESSION") {
            // ruleid: berite.kotlin.cookie-insecure
            cookie.secure = false
            // ruleid: berite.kotlin.cookie-insecure
            cookie.httpOnly = false
            // ok: berite.kotlin.cookie-insecure
            cookie.extensions["SameSite"] = "lax"
        }
    }
}

class Cookies {
    fun set(resp: HttpServletResponse, sid: String) {
        val cookie = Cookie("SID", sid)
        // ruleid: berite.kotlin.cookie-insecure
        cookie.isHttpOnly = false
        // ok: berite.kotlin.cookie-insecure
        cookie.secure = true
        // ruleid: berite.kotlin.cookie-insecure
        val rc = ResponseCookie.from("SID", sid).secure(false).build()
        // ok: berite.kotlin.cookie-insecure
        connector.secure = false
    }
}
