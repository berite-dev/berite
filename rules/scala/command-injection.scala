// Test cases for berite.scala.command-injection (opengrep --test). AGPL-3.0, see LICENSE.
package demo

import javax.inject.Inject
import play.api.mvc._
import scala.sys.process._

class ToolsController @Inject()(cc: ControllerComponents) extends AbstractController(cc) {
  def ping(host: String) = Action {
    // ruleid: berite.scala.command-injection
    val out = s"ping -c 1 $host".!!
    // ruleid: berite.scala.command-injection
    Seq("sh", "-c", s"nslookup $host").!
    // ok: berite.scala.command-injection
    Seq("ping", "-c", "1", "--", host).!
    // ok: berite.scala.command-injection
    "uptime".!
    Ok(out)
  }
}

object Routes {
  val route =
    path("run") {
      parameter("tool") { tool =>
        // ruleid: berite.scala.command-injection
        Process(tool).!
        // ruleid: berite.scala.command-injection
        Process(Seq(tool, "--version")).!
        // ok: berite.scala.command-injection
        Process(Seq("convert", "--", tool)).!
        complete("ok")
      }
    }
}
