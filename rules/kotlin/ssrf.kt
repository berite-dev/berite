// Test cases for berite.kotlin.ssrf (opengrep --test). AGPL-3.0, see LICENSE.
package demo

import io.ktor.client.*
import io.ktor.client.request.*
import io.ktor.server.application.*
import io.ktor.server.routing.*
import java.net.URL
import org.springframework.web.bind.annotation.*
import org.springframework.web.client.RestTemplate

@RestController
class PreviewController(private val restTemplate: RestTemplate) {
    @GetMapping("/preview")
    fun preview(@RequestParam url: String): String {
        // ruleid: berite.kotlin.ssrf
        val text = URL(url).readText()
        // ruleid: berite.kotlin.ssrf
        restTemplate.getForObject(url, String::class.java)
        // ok: berite.kotlin.ssrf
        restTemplate.getForObject("https://api.example.com/users/$url", String::class.java)
        // ok: berite.kotlin.ssrf
        restTemplate.getForObject("https://api.example.com/users/" + url, String::class.java)
        return text
    }
}

fun Application.proxy(client: HttpClient) {
    routing {
        get("/fetch") {
            val target = call.request.queryParameters["target"]!!
            // ruleid: berite.kotlin.ssrf
            val r = client.get(target)
            // ruleid: berite.kotlin.ssrf
            val s = client.get("http://$target/status")
            // ok: berite.kotlin.ssrf
            val t = client.get("https://status.example.com/ping")
            // ok: berite.kotlin.ssrf
            val m = cache.get(target)
            // ok: berite.kotlin.ssrf
            val p = client.request("https://$lang.wikipedia.org${call.request.uri}")
        }
    }
}
