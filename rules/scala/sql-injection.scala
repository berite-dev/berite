// Test cases for berite.scala.sql-injection (opengrep --test). AGPL-3.0, see LICENSE.
package demo

import javax.inject.Inject
import play.api.mvc._
import slick.jdbc.PostgresProfile.api._

class UserController @Inject()(cc: ControllerComponents) extends AbstractController(cc) {
  def search() = Action { implicit request =>
    val q = request.getQueryString("q").getOrElse("")
    // ruleid: berite.scala.sql-injection
    val rows = db.run(sql"SELECT * FROM users WHERE name LIKE '%#$q%'".as[String])
    // ok: berite.scala.sql-injection
    val safe = db.run(sql"SELECT * FROM users WHERE name LIKE $q".as[String])
    // ruleid: berite.scala.sql-injection
    val anorm = SQL(s"SELECT * FROM users WHERE name = '$q'").as(parser.*)
    // ok: berite.scala.sql-injection
    val bound = SQL("SELECT * FROM users WHERE name = {name}").on("name" -> q).as(parser.*)
    Ok(rows.toString)
  }

  def show(id: String) = Action {
    val st = conn.createStatement()
    // ruleid: berite.scala.sql-injection
    st.executeQuery("SELECT * FROM users WHERE id = '" + id + "'")
    // ok: berite.scala.sql-injection
    st.executeQuery("SELECT * FROM users WHERE id = " + id.toInt)
    Ok("x")
  }
}

object Routes {
  val route =
    path("orders") {
      parameter("sort") { sort =>
        // ruleid: berite.scala.sql-injection
        val q = sql"SELECT * FROM orders ORDER BY #${sort}".as[String]
        // ruleid: berite.scala.sql-injection
        val f = Fragment.const(s"ORDER BY $sort")
        // ok: berite.scala.sql-injection
        val fixed = sql"SELECT * FROM orders ORDER BY #$DefaultSort".as[String]
        complete("ok")
      }
    }
}

object Reports {
  // a method's own argument is not request data
  def monthly(month: String) = sql"SELECT * FROM reports WHERE month = '#$month'".as[String]
}
