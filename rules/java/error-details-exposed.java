// Test cases for berite.java.error-details-exposed (opengrep --test). AGPL-3.0, see LICENSE.
package demo;

import java.io.*;
import javax.servlet.http.*;

class Errors extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        try {
            work();
        } catch (Exception e) {
            // ruleid: berite.java.error-details-exposed
            e.printStackTrace(resp.getWriter());
            // ok: berite.java.error-details-exposed
            e.printStackTrace();
            // ok: berite.java.error-details-exposed
            log.error("work failed", e);
        }
    }

    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        PrintWriter out = resp.getWriter();
        try {
            work();
        } catch (Exception e) {
            // ruleid: berite.java.error-details-exposed
            e.printStackTrace(out);
        }
    }
}

// ruleid: berite.java.error-details-exposed
@EnableWebSecurity(debug = true)
class SecurityConfig {
}

// ok: berite.java.error-details-exposed
@EnableWebSecurity
class ProdSecurityConfig {
}
