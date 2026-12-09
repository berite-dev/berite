// Test cases for berite.kotlin.sql-string-built (opengrep --test). AGPL-3.0, see LICENSE.
package demo

class OrderDao(private val jdbcTemplate: JdbcTemplate) {
    fun byStatus(conn: Connection, status: String, sort: String) {
        val st = conn.createStatement()
        // ruleid: berite.kotlin.sql-string-built
        st.executeQuery("SELECT * FROM orders WHERE status = '$status'")
        val sql = "SELECT id FROM orders ORDER BY ${sort}"
        // ruleid: berite.kotlin.sql-string-built
        st.executeQuery(sql)
        // ruleid: berite.kotlin.sql-string-built
        jdbcTemplate.update("DELETE FROM orders WHERE owner = '" + status + "'")
        // ok: berite.kotlin.sql-string-built
        st.executeQuery("SELECT * FROM $TABLE WHERE id = 1")
        // ok: berite.kotlin.sql-string-built
        jdbcTemplate.queryForList("SELECT * FROM orders WHERE status = ?", status)
        // ok: berite.kotlin.sql-string-built
        log.info("select from cache failed for $status")
        // ok: berite.kotlin.sql-string-built
        st.executeQuery("SELECT * FROM orders WHERE status = 'open'")
    }

    companion object {
        const val TABLE = "orders"
    }
}
