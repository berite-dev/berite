// Test cases for berite.java.template-injection (opengrep --test). AGPL-3.0, see LICENSE.
package demo;

import java.io.*;
import javax.servlet.http.*;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.*;

@Controller
public class PageController {
    @GetMapping("/page")
    public String page(@RequestParam String section) {
        // ruleid: berite.java.template-injection
        return "pages/" + section;
    }

    @GetMapping("/doc")
    public String doc(@RequestParam String lang) {
        // ruleid: berite.java.template-injection
        return lang;
    }

    @GetMapping("/fixed")
    public String fixed(@RequestParam String lang, Model model) {
        model.addAttribute("lang", lang);
        // ok: berite.java.template-injection
        return "pages/index";
    }

    @PostMapping("/notify")
    public String notify(HttpServletRequest request) {
        Map<String, String> params = new HashMap<>();
        params.put("sign", request.getParameter("sign"));
        // ok: berite.java.template-injection
        return payService.verify(params);
    }

    @GetMapping("/next")
    public String next(@RequestParam String next) {
        // ok: berite.java.template-injection
        new ModelAndView("redirect:" + next);
        // ok: berite.java.template-injection
        return "redirect:/items/" + next;
    }

    @GetMapping("/api")
    @ResponseBody
    public String api(@RequestParam String q) {
        // ok: berite.java.template-injection
        return q;
    }

    @PostMapping("/mail/preview")
    public void preview(@RequestBody MailForm form, HttpServletResponse resp) throws Exception {
        StringWriter out = new StringWriter();
        // ruleid: berite.java.template-injection
        Velocity.evaluate(new VelocityContext(), out, "mail", form.getBody());
        // ruleid: berite.java.template-injection
        Template t = new Template("mail", new StringReader(form.getBody()), cfg);
        // ok: berite.java.template-injection
        Template u = cfg.getTemplate("mail.ftl");
    }
}

class Mails extends HttpServlet {
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        // ruleid: berite.java.template-injection
        Template t = handlebars.compileInline(req.getParameter("tpl"));
        // ok: berite.java.template-injection
        Template u = handlebars.compile("mail");
    }
}
