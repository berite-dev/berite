// Test cases for berite.kotlin.reflected-xss (opengrep --test). AGPL-3.0, see LICENSE.
package demo

import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.html.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import kotlinx.html.*

fun Application.pages() {
    routing {
        get("/hello") {
            val name = call.request.queryParameters["name"]
            // ruleid: berite.kotlin.reflected-xss
            call.respondText("<h1>Hello $name</h1>", ContentType.Text.Html)
            // ok: berite.kotlin.reflected-xss
            call.respondText("Hello $name", ContentType.Text.Plain)
            // ok: berite.kotlin.reflected-xss
            call.respondText("<h1>Hello ${escapeHTML(name)}</h1>", ContentType.Text.Html)
        }
        get("/raw") {
            val q = call.parameters["q"]
            call.respondHtml {
                body {
                    // ok: berite.kotlin.reflected-xss
                    p { +"Results for $q" }
                    unsafe {
                        // ruleid: berite.kotlin.reflected-xss
                        +"<p>$q</p>"
                    }
                }
            }
        }
    }
}

class Hello : HttpServlet() {
    override fun doGet(request: HttpServletRequest, response: HttpServletResponse) {
        // ruleid: berite.kotlin.reflected-xss
        response.writer.println("<h1>Hello ${request.getParameter("name")}</h1>")
        // ok: berite.kotlin.reflected-xss
        response.writer.println("<h1>Hello</h1>")
    }
}
