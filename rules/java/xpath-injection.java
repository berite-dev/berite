// Test cases for berite.java.xpath-injection (opengrep --test). AGPL-3.0, see LICENSE.
package demo;

import javax.servlet.http.*;
import javax.xml.xpath.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class CatalogController {
    @GetMapping("/book")
    public String book(@RequestParam String title) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        // ruleid: berite.java.xpath-injection
        String r = xpath.evaluate("//book[title='" + title + "']/price", doc);
        // ok: berite.java.xpath-injection
        String fixed = xpath.evaluate("//book[1]/price", doc);
        // ruleid: berite.java.xpath-injection
        XPathExpression e = xpath.compile("//user[name='" + title + "']");
        // ok: berite.java.xpath-injection
        calculator.evaluate(title);
        return r;
    }
}

class Users extends HttpServlet {
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String user = request.getParameter("user");
        // ruleid: berite.java.xpath-injection
        Node n = document.selectSingleNode("//user[@name='" + user + "']");
        // ok: berite.java.xpath-injection
        Node m = document.selectSingleNode("//user[@id='" + Integer.parseInt(request.getParameter("id")) + "']");
    }
}
