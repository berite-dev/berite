// Test cases for berite.scala.ssrf (opengrep --test). AGPL-3.0, see LICENSE.
package demo

import javax.inject.Inject
import play.api.libs.ws.WSClient
import play.api.mvc._

class PreviewController @Inject()(ws: WSClient, cc: ControllerComponents) extends AbstractController(cc) {
  def preview(url: String) = Action.async {
    // ruleid: berite.scala.ssrf
    ws.url(url).get().map(r => Ok(r.body))
  }

  def user(id: String) = Action.async {
    // ok: berite.scala.ssrf
    ws.url(s"https://api.example.com/users/$id").get().map(r => Ok(r.body))
  }

  def fetch() = Action { implicit request =>
    val target = request.getQueryString("target").getOrElse("")
    // ruleid: berite.scala.ssrf
    val body = scala.io.Source.fromURL(target).mkString
    Ok(body)
  }
}

object Routes {
  val route =
    path("proxy") {
      parameter("host") { host =>
        // ruleid: berite.scala.ssrf
        val f = Http().singleRequest(HttpRequest(uri = s"http://$host/status"))
        // ok: berite.scala.ssrf
        val g = Http().singleRequest(HttpRequest(uri = "https://status.example.com/ping"))
        complete("ok")
      }
    }
}
