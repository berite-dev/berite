// Test cases for berite.scala.open-redirect (opengrep --test). AGPL-3.0, see LICENSE.
package demo

import javax.inject.Inject
import play.api.mvc._

class LoginController @Inject()(cc: ControllerComponents) extends AbstractController(cc) {
  def login(next: String) = Action {
    // ruleid: berite.scala.open-redirect
    Redirect(next)
  }

  def item(id: String) = Action {
    // ok: berite.scala.open-redirect
    Redirect(s"/items/$id")
  }

  def home() = Action { implicit request =>
    // ok: berite.scala.open-redirect
    Redirect(routes.HomeController.index())
  }

  def back() = Action { implicit request =>
    // ruleid: berite.scala.open-redirect
    Redirect(request.getQueryString("returnTo").getOrElse("/"))
  }

  def keepQuery(path: String) = Action { implicit req =>
    // ok: berite.scala.open-redirect
    Redirect(routes.Home.index().url + req.rawQueryString)
  }

  def nextWithQuery(next: String) = Action { implicit req =>
    // ruleid: berite.scala.open-redirect
    Redirect(next + "?ref=login")
  }
}

object Routes {
  val route =
    path("go") {
      parameter("to") { to =>
        // ruleid: berite.scala.open-redirect
        redirect(to, StatusCodes.Found)
      }
    }
}
