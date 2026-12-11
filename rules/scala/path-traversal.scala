// Test cases for berite.scala.path-traversal (opengrep --test). AGPL-3.0, see LICENSE.
package demo

import java.io.File
import java.nio.file.{Files, Paths}
import javax.inject.Inject
import play.api.mvc._

class FileController @Inject()(cc: ControllerComponents) extends AbstractController(cc) {
  private val base = Paths.get("/srv/files")

  def download(name: String) = Action {
    // ruleid: berite.scala.path-traversal
    Ok.sendFile(new File(s"/srv/files/$name"))
  }

  def safe(name: String) = Action {
    // ok: berite.scala.path-traversal
    Ok.sendFile(new File("/srv/files/" + new File(name).getName))
  }

  def read() = Action { implicit request =>
    val f = request.getQueryString("f").getOrElse("")
    // ruleid: berite.scala.path-traversal
    val text = scala.io.Source.fromFile("/var/log/app/" + f).mkString
    // ok: berite.scala.path-traversal
    val fixed = scala.io.Source.fromFile("/var/log/app/app.log").mkString
    Ok(text)
  }
}

object Routes {
  val route =
    path("files" / Segment) { name =>
      // ruleid: berite.scala.path-traversal
      getFromFile(s"/srv/public/$name")
    } ~
    path("rm") {
      parameter("p") { p =>
        // ruleid: berite.scala.path-traversal
        Files.delete(Paths.get("/data", p))
        complete("ok")
      }
    }
}
