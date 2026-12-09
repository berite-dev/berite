// Test cases for berite.kotlin.open-redirect (opengrep --test). AGPL-3.0, see LICENSE.
package demo

import io.ktor.server.application.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import org.springframework.stereotype.Controller
import org.springframework.web.bind.annotation.*

@Controller
class LoginController {
    @PostMapping("/login")
    fun login(@RequestParam("next") next: String): String {
        // ruleid: berite.kotlin.open-redirect
        return "redirect:$next"
    }

    @GetMapping("/item")
    fun item(@RequestParam id: String): String {
        // ok: berite.kotlin.open-redirect
        return "redirect:/items/$id"
    }

    @GetMapping("/home")
    fun home(): String {
        // ok: berite.kotlin.open-redirect
        return "redirect:/"
    }
}

fun Application.auth() {
    routing {
        get("/logout") {
            val to = call.request.queryParameters["returnTo"] ?: "/"
            // ruleid: berite.kotlin.open-redirect
            call.respondRedirect(to)
        }
        get("/account") {
            val id = call.parameters["id"]
            // ok: berite.kotlin.open-redirect
            call.respondRedirect("/account/$id")
            // ok: berite.kotlin.open-redirect
            call.response.header("Location", "${call.request.uri}/$id")
        }
    }
}

class Back : HttpServlet() {
    override fun doGet(request: HttpServletRequest, response: HttpServletResponse) {
        // ruleid: berite.kotlin.open-redirect
        response.sendRedirect(request.getParameter("url"))
    }
}
