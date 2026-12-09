// Test cases for berite.kotlin.path-traversal (opengrep --test). AGPL-3.0, see LICENSE.
package demo

import io.ktor.server.application.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import java.io.File
import java.nio.file.*
import org.springframework.web.bind.annotation.*

@RestController
class FileController {
    private val base = Paths.get("/srv/files")

    @GetMapping("/download")
    fun download(@RequestParam("name") name: String): ByteArray {
        // ruleid: berite.kotlin.path-traversal
        return File("/srv/files/$name").readBytes()
    }

    @GetMapping("/safe")
    fun safe(@RequestParam name: String): ByteArray {
        // ok: berite.kotlin.path-traversal
        return File("/srv/files/" + File(name).name).readBytes()
    }

    @GetMapping("/checked")
    fun checked(@RequestParam name: String): ByteArray {
        val p = base.resolve(name).normalize()
        require(p.startsWith(base))
        // ok: berite.kotlin.path-traversal
        return Files.readAllBytes(p)
    }

    @DeleteMapping("/docs")
    fun remove(@RequestParam doc: String) {
        // ruleid: berite.kotlin.path-traversal
        Files.delete(Path.of("/data", doc))
    }
}

fun Application.files() {
    routing {
        get("/f/{name}") {
            val name = call.parameters["name"]!!
            // ruleid: berite.kotlin.path-traversal
            call.respondFile(File("/srv/public"), name)
            // ok: berite.kotlin.path-traversal
            call.respondFile(File("/srv/public/index.html"))
        }
    }
}
