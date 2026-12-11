// Test cases for berite.java.sql-injection (opengrep --test). AGPL-3.0, see LICENSE.
package demo;

import java.sql.*;
import javax.persistence.EntityManager;
import javax.servlet.http.*;
import javax.ws.rs.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

@RestController
public class UserController {
    private JdbcTemplate jdbcTemplate;
    private EntityManager em;
    private Connection conn;

    @GetMapping("/users")
    public Object find(@RequestParam("name") String name, @RequestParam int age, @PathVariable("id") Long id) throws SQLException {
        Statement stmt = conn.createStatement();
        // ruleid: berite.java.sql-injection
        stmt.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
        // ruleid: berite.java.sql-injection
        jdbcTemplate.queryForList(String.format("SELECT * FROM users WHERE name = '%s'", name));
        // ruleid: berite.java.sql-injection
        em.createQuery("FROM User u WHERE u.name = '" + name + "'").getResultList();
        // ruleid: berite.java.sql-injection
        PreparedStatement bad = conn.prepareStatement("SELECT * FROM users ORDER BY " + name);
        // ok: berite.java.sql-injection
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?");
        ps.setString(1, name);
        // ok: berite.java.sql-injection
        jdbcTemplate.queryForList("SELECT * FROM users WHERE name = ?", name);
        // ok: berite.java.sql-injection
        stmt.executeQuery("SELECT * FROM users WHERE age = " + age);
        // ok: berite.java.sql-injection
        stmt.executeQuery("SELECT * FROM users WHERE id = " + id);
        // ok: berite.java.sql-injection
        em.createQuery("FROM User u WHERE u.name = :n").setParameter("n", name).getResultList();
        return null;
    }

    @PostMapping("/search")
    public Object search(@Valid @RequestBody SearchForm form) {
        String sql = "SELECT * FROM items WHERE title LIKE '%" + form.getTitle() + "%'";
        // ruleid: berite.java.sql-injection
        return jdbcTemplate.query(sql, new ItemMapper());
    }

    @GetMapping("/sorted")
    public Object sorted(@RequestParam String sort) {
        // ruleid: berite.java.sql-injection
        return repo.findAll(JpaSort.unsafe(sort));
    }
}

public class LegacyServlet extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws SQLException {
        String user = req.getParameter("user");
        Statement st = conn.createStatement();
        // ruleid: berite.java.sql-injection
        st.execute("DELETE FROM carts WHERE owner = '" + user + "'");
        // ok: berite.java.sql-injection
        st.execute("DELETE FROM carts WHERE id = " + Integer.parseInt(req.getParameter("id")));
        // ok: berite.java.sql-injection
        executor.execute(() -> log(user));
    }
}

@Path("/orders")
public class OrderResource {
    @GET
    public Object list(@QueryParam("status") String status) {
        // ruleid: berite.java.sql-injection
        return session.createNativeQuery("SELECT * FROM orders WHERE status = '" + status + "'").list();
    }
}

class Report {
    // a method's own argument is not request data
    Object run(String where) throws SQLException {
        // ok: berite.java.sql-injection
        return conn.createStatement().executeQuery("SELECT * FROM r WHERE " + where);
    }
}
