// Test cases for berite.java.reflected-xss (opengrep --test). AGPL-3.0, see LICENSE.
package demo;

import java.io.*;
import javax.servlet.http.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.util.HtmlUtils;

class Hello extends HttpServlet {
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String name = request.getParameter("name");
        response.setContentType("text/html");
        PrintWriter out = response.getWriter();
        // ruleid: berite.java.reflected-xss
        out.println("<h1>Hello " + name + "</h1>");
        // ok: berite.java.reflected-xss
        out.println("<h1>Hello " + HtmlUtils.htmlEscape(name) + "</h1>");
        // ok: berite.java.reflected-xss
        out.println("<h1>Hello " + Encode.forHtml(name) + "</h1>");
        // ok: berite.java.reflected-xss
        out.println("<h1>Hello</h1>");
    }

    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        // ruleid: berite.java.reflected-xss
        resp.getWriter().write("Not found: " + req.getRequestURI());
        // ruleid: berite.java.reflected-xss
        resp.getOutputStream().write(req.getParameter("msg").getBytes());
    }
}

@Controller
class Search {
    @GetMapping("/s")
    public void s(@RequestParam String q, HttpServletResponse response) throws IOException {
        // ruleid: berite.java.reflected-xss
        response.getWriter().printf("<p>Results for %s</p>", q);
        // ok: berite.java.reflected-xss
        response.getWriter().write(mapper.writeValueAsString(q));
    }
}
