// Test cases for berite.scala.reflected-xss (opengrep --test). AGPL-3.0, see LICENSE.
package demo

import javax.inject.Inject
import play.api.mvc._
import play.twirl.api.{Html, HtmlFormat}

class HelloController @Inject()(cc: ControllerComponents) extends AbstractController(cc) {
  def hello(name: String) = Action {
    // ruleid: berite.scala.reflected-xss
    Ok(s"<h1>Hello $name</h1>").as(HTML)
  }

  def raw() = Action { implicit request =>
    val q = request.getQueryString("q").getOrElse("")
    // ruleid: berite.scala.reflected-xss
    Ok(Html(s"<p>Results for $q</p>"))
  }

  def safe(name: String) = Action {
    // ok: berite.scala.reflected-xss
    Ok(s"<h1>Hello ${HtmlFormat.escape(name)}</h1>").as(HTML)
  }

  def text(name: String) = Action {
    // ok: berite.scala.reflected-xss
    Ok(s"Hello $name")
  }
}

object Routes {
  val route =
    path("hi") {
      parameter("name") { name =>
        // ruleid: berite.scala.reflected-xss
        complete(HttpEntity(ContentTypes.`text/html(UTF-8)`, s"<h1>$name</h1>"))
      }
    }
}
