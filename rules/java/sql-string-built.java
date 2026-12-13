// Test cases for berite.java.sql-string-built (opengrep --test). AGPL-3.0, see LICENSE.
package demo;

import java.sql.*;

class OrderDao {
    private static final String TABLE = "orders";

    List<Order> byStatus(Connection conn, String status, int limit, String sort) throws SQLException {
        Statement st = conn.createStatement();
        // ruleid: berite.java.sql-string-built
        st.executeQuery("SELECT * FROM orders WHERE status = '" + status + "'");
        String sql = "SELECT id FROM orders ORDER BY " + sort;
        // ruleid: berite.java.sql-string-built
        st.executeQuery(sql);
        // ruleid: berite.java.sql-string-built
        jdbcTemplate.update(String.format("DELETE FROM orders WHERE owner = '%s'", status));
        // ruleid: berite.java.sql-string-built
        em.createQuery("select o from Order o where o.note like '%" + status + "%'");
        // ok: berite.java.sql-string-built
        st.executeQuery("SELECT * FROM orders LIMIT " + limit);
        // ok: berite.java.sql-string-built
        st.executeQuery("SELECT * FROM " + TABLE + " WHERE id = 1");
        // ok: berite.java.sql-string-built
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM orders WHERE status = ?");
        // ok: berite.java.sql-string-built
        log.info("select from cache failed for " + status);
        // ok: berite.java.sql-string-built
        st.executeQuery("SELECT * FROM orders WHERE status = 'open'");
        return null;
    }
}

// request data is sql-injection's finding; a value from elsewhere in the same handler is still this rule's
@RestController
class OwnerController {
    private Connection conn;

    @GetMapping("/orders")
    public Object find(@RequestParam("owner") String owner) throws SQLException {
        Statement st = conn.createStatement();
        String fallback = settings.defaultOwner();
        // ok: berite.java.sql-string-built
        st.executeQuery("SELECT * FROM orders WHERE owner = '" + owner + "'");
        // ruleid: berite.java.sql-string-built
        st.executeQuery("SELECT * FROM orders WHERE owner = '" + fallback + "'");
        return null;
    }
}
