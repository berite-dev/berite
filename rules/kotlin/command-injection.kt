// Test cases for berite.kotlin.command-injection (opengrep --test). AGPL-3.0, see LICENSE.
package demo

import io.ktor.server.application.*
import io.ktor.server.routing.*
import org.springframework.web.bind.annotation.*

@RestController
class ToolsController {
    @GetMapping("/ping")
    fun ping(@RequestParam host: String): String {
        // ruleid: berite.kotlin.command-injection
        Runtime.getRuntime().exec("ping -c 1 $host")
        // ruleid: berite.kotlin.command-injection
        ProcessBuilder("bash", "-c", "nslookup $host").start()
        // ruleid: berite.kotlin.command-injection
        ProcessBuilder(listOf("sh", "-c", "dig $host")).start()
        // ok: berite.kotlin.command-injection
        ProcessBuilder("ping", "-c", "1", "--", host).start()
        // ok: berite.kotlin.command-injection
        Runtime.getRuntime().exec("uptime")
        return "ok"
    }
}

fun Application.tools() {
    routing {
        post("/run") {
            val tool = call.receiveText()
            // ruleid: berite.kotlin.command-injection
            ProcessBuilder(tool, "--version").start()
            val pid = call.parameters["pid"]
            // ok: berite.kotlin.command-injection
            ProcessBuilder("kill", pid!!.toInt().toString()).start()
        }
    }
}
