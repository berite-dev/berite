// Test cases for berite.java.regex-injection (opengrep --test). AGPL-3.0, see LICENSE.
package demo;

import java.util.regex.Pattern;
import javax.servlet.http.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class FilterController {
    @GetMapping("/filter")
    public List<String> filter(@RequestParam String q, @RequestParam String text) {
        // ruleid: berite.java.regex-injection
        Pattern p = Pattern.compile(q);
        // ruleid: berite.java.regex-injection
        Pattern partial = Pattern.compile("^user-" + q + "$", Pattern.CASE_INSENSITIVE);
        // ok: berite.java.regex-injection
        Pattern quoted = Pattern.compile("^user-" + Pattern.quote(q) + "$");
        // ok: berite.java.regex-injection
        Pattern fixed = Pattern.compile("^[a-z]+$");
        // ok: berite.java.regex-injection
        boolean ok = fixed.matcher(q).matches();
        return List.of();
    }
}

class Grep extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        String body = "a,b,c";
        String sep = req.getParameter("sep");
        // ruleid: berite.java.regex-injection
        String[] parts = body.split(sep);
        // ok: berite.java.regex-injection
        String[] fixedParts = sep.split(",");
    }
}
