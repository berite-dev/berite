// Test cases for berite.java.jndi-injection (opengrep --test). AGPL-3.0, see LICENSE.
package demo;

import javax.naming.*;
import javax.servlet.http.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class DataSourceController {
    @GetMapping("/ds")
    public Object ds(@RequestParam String name) throws Exception {
        Context ctx = new InitialContext();
        // ruleid: berite.java.jndi-injection
        Object o = ctx.lookup(name);
        // ok: berite.java.jndi-injection
        Object fixed = ctx.lookup("java:comp/env/jdbc/app");
        // ok: berite.java.jndi-injection
        Object local = ctx.lookup("java:comp/env/jdbc/" + name);
        // ok: berite.java.jndi-injection
        Object cached = cache.lookup(name);
        return o;
    }
}

class Lookup extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        // ruleid: berite.java.jndi-injection
        Object o = InitialContext.doLookup(req.getParameter("res"));
        // ruleid: berite.java.jndi-injection
        new InitialContext().lookup(req.getHeader("X-Resource"));
    }
}
