// Test cases for berite.java.open-redirect (opengrep --test). AGPL-3.0, see LICENSE.
package demo;

import java.net.URI;
import javax.servlet.http.*;
import javax.ws.rs.*;
import javax.ws.rs.core.Response;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.*;

@Controller
public class LoginController {
    @PostMapping("/login")
    public String login(@RequestParam("next") String next) {
        // ruleid: berite.java.open-redirect
        return "redirect:" + next;
    }

    @GetMapping("/logout")
    public RedirectView logout(@RequestParam String returnTo) {
        // ruleid: berite.java.open-redirect
        return new RedirectView(returnTo);
    }

    @GetMapping("/item")
    public String item(@RequestParam String id) {
        // ok: berite.java.open-redirect
        return "redirect:/items/" + id;
    }

    @GetMapping("/go")
    public String go(@RequestParam String to) {
        // ruleid: berite.java.open-redirect
        return "redirect:/" + to;
    }

    @GetMapping("/home")
    public String home() {
        // ok: berite.java.open-redirect
        return "redirect:/";
    }
}

class Back extends HttpServlet {
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String target = request.getParameter("url");
        // ruleid: berite.java.open-redirect
        response.sendRedirect(target);
        // ruleid: berite.java.open-redirect
        response.setHeader("Location", request.getHeader("Referer"));
        // ok: berite.java.open-redirect
        response.sendRedirect(request.getContextPath() + "/home");
        // ok: berite.java.open-redirect
        response.sendRedirect("/account?id=" + target);
        // ok: berite.java.open-redirect
        dto.setUrl(target);
        String path = request.getContextPath() + "/secured" + request.getPathInfo();
        String q = request.getQueryString();
        if (q != null)
            path += '?' + q;
        // ok: berite.java.open-redirect
        response.setHeader("Location", path);
    }
}

@Path("/r")
class R {
    @GET
    public Response r(@QueryParam("u") String u) {
        // ruleid: berite.java.open-redirect
        return Response.seeOther(URI.create(u)).build();
    }
}
