// Test cases for berite.java.unsafe-reflection (opengrep --test). AGPL-3.0, see LICENSE.
package demo;

import javax.servlet.http.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class PluginController {
    private static final Map<String, Class<?>> PLUGINS = Map.of("csv", CsvExport.class);

    @PostMapping("/export")
    public Object export(@RequestParam String type) throws Exception {
        // ruleid: berite.java.unsafe-reflection
        Class<?> c = Class.forName("com.example.export." + type);
        // ok: berite.java.unsafe-reflection
        Class<?> d = PLUGINS.get(type);
        // ok: berite.java.unsafe-reflection
        Class<?> e = Class.forName("com.example.export.CsvExport");
        return c.getDeclaredConstructor().newInstance();
    }
}

class Loader extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        // ruleid: berite.java.unsafe-reflection
        Object o = getClass().getClassLoader().loadClass(req.getParameter("cls")).newInstance();
    }
}
