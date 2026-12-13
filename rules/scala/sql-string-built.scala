// Test cases for berite.scala.sql-string-built (opengrep --test). AGPL-3.0, see LICENSE.
package demo

import slick.jdbc.PostgresProfile.api._

class OrderDao(db: Database) {
  private val Table = "orders"

  def byStatus(status: String, sort: String, limit: Int) = {
    // ruleid: berite.scala.sql-string-built
    val a = sql"SELECT * FROM orders WHERE status = '#$status'".as[String]
    // ruleid: berite.scala.sql-string-built
    val b = sql"SELECT * FROM orders ORDER BY #${sort.toLowerCase}".as[String]
    // ok: berite.scala.sql-string-built
    val c = sql"SELECT * FROM #$Table WHERE status = $status".as[String]
    // ok: berite.scala.sql-string-built
    val d = sql"SELECT * FROM orders WHERE status = $status".as[String]
    // ruleid: berite.scala.sql-string-built
    val e = SQL(s"SELECT * FROM orders WHERE status = '$status'")
    // ok: berite.scala.sql-string-built
    val f = SQL("SELECT * FROM orders WHERE status = {status}").on("status" -> status)
    // ruleid: berite.scala.sql-string-built
    conn.createStatement().executeQuery("SELECT * FROM orders WHERE status = '" + status + "'")
    // ok: berite.scala.sql-string-built
    val title = s"Order #$status"
    // ruleid: berite.scala.sql-string-built
    val g = sqlu"""UPDATE orders SET owner = '#$status'
      WHERE id = $limit"""
  }
}

// request data is sql-injection's finding; a value from elsewhere in the same action is still this rule's
class OwnerController @Inject()(cc: ControllerComponents) extends AbstractController(cc) {
  def search() = Action { implicit request =>
    val q = request.getQueryString("q").getOrElse("")
    val owner = settings.defaultOwner
    // ok: berite.scala.sql-string-built
    val mine = SQL(s"SELECT * FROM orders WHERE owner = '$q'")
    // ruleid: berite.scala.sql-string-built
    val theirs = SQL(s"SELECT * FROM orders WHERE owner = '$owner'")
    Ok("x")
  }
}
