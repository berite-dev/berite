// Test cases for berite.kotlin.sql-injection (opengrep --test). AGPL-3.0, see LICENSE.
package demo

import io.ktor.server.application.*
import io.ktor.server.routing.*
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.web.bind.annotation.*

@RestController
class UserController(private val jdbcTemplate: JdbcTemplate, private val em: EntityManager) {
    @GetMapping("/users")
    fun find(@RequestParam("name") name: String, @RequestParam age: Int): Any {
        val stmt = conn.createStatement()
        // ruleid: berite.kotlin.sql-injection
        stmt.executeQuery("SELECT * FROM users WHERE name = '$name'")
        // ruleid: berite.kotlin.sql-injection
        jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '" + name + "'")
        // ruleid: berite.kotlin.sql-injection
        em.createQuery("FROM User u WHERE u.name = '${name}'").resultList
        // ok: berite.kotlin.sql-injection
        jdbcTemplate.queryForList("SELECT * FROM users WHERE name = ?", name)
        // ok: berite.kotlin.sql-injection
        stmt.executeQuery("SELECT * FROM users WHERE age = $age")
        // ok: berite.kotlin.sql-injection
        em.createQuery("FROM User u WHERE u.name = :n").setParameter("n", name).resultList
        return Unit
    }

    @PostMapping("/search")
    fun search(@RequestBody form: SearchForm) = jdbcTemplate.query(
        // ruleid: berite.kotlin.sql-injection
        "SELECT * FROM items WHERE title LIKE '%${form.title}%'", mapper)
}

class LegacyServlet : HttpServlet() {
    override fun doGet(req: HttpServletRequest, resp: HttpServletResponse) {
        val user = req.getParameter("user")
        // ruleid: berite.kotlin.sql-injection
        conn.createStatement().execute("DELETE FROM carts WHERE owner = '$user'")
        // ok: berite.kotlin.sql-injection
        conn.createStatement().execute("DELETE FROM carts WHERE id = ${req.getParameter("id").toInt()}")
    }
}

fun Application.routes() {
    routing {
        get("/orders") {
            val status = call.request.queryParameters["status"]
            transaction {
                // ruleid: berite.kotlin.sql-injection
                exec("SELECT * FROM orders WHERE status = '$status'")
            }
            // ok: berite.kotlin.sql-injection
            transaction { exec("SELECT count(*) FROM orders") }
        }
    }
}

class Report {
    // a function's own argument is not request data
    fun run(where: String) = conn.createStatement().executeQuery("SELECT * FROM r WHERE $where")
}
