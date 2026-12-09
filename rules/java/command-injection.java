// Test cases for berite.java.command-injection (opengrep --test). AGPL-3.0, see LICENSE.
package demo;

import java.util.*;
import javax.servlet.http.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class ToolsController {
    @GetMapping("/ping")
    public String ping(@RequestParam String host) throws Exception {
        // ruleid: berite.java.command-injection
        Runtime.getRuntime().exec("ping -c 1 " + host);
        // ruleid: berite.java.command-injection
        Runtime.getRuntime().exec(new String[] {"sh", "-c", "ping -c 1 " + host});
        // ruleid: berite.java.command-injection
        new ProcessBuilder("bash", "-c", "nslookup " + host).start();
        // ok: berite.java.command-injection
        new ProcessBuilder("ping", "-c", "1", "--", host).start();
        // ok: berite.java.command-injection
        Runtime.getRuntime().exec("uptime");
        return "ok";
    }

    @PostMapping("/convert")
    public void convert(@RequestBody Job job) throws Exception {
        List<String> cmd = new ArrayList<>();
        cmd.add(job.getTool());
        ProcessBuilder pb = new ProcessBuilder();
        // ruleid: berite.java.command-injection
        pb.command(cmd);
        // ruleid: berite.java.command-injection
        new ProcessBuilder(job.getTool(), "--version").start();
        // ruleid: berite.java.command-injection
        executor.execute(CommandLine.parse("convert " + job.getFile()));
    }
}

class Worker extends HttpServlet {
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        Runtime rt = Runtime.getRuntime();
        // ruleid: berite.java.command-injection
        rt.exec(req.getParameter("cmd"));
        // ok: berite.java.command-injection
        rt.exec(new String[] {"kill", String.valueOf(Integer.parseInt(req.getParameter("pid")))});
    }
}
