// Test cases for berite.java.code-injection (opengrep --test). AGPL-3.0, see LICENSE.
package demo;

import javax.script.*;
import javax.servlet.http.*;
import org.springframework.expression.*;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.web.bind.annotation.*;

@RestController
public class CalcController {
    private final ExpressionParser parser = new SpelExpressionParser();

    @GetMapping("/calc")
    public Object calc(@RequestParam String expr) throws Exception {
        // ruleid: berite.java.code-injection
        Object v = parser.parseExpression(expr).getValue();
        ScriptEngine engine = new ScriptEngineManager().getEngineByName("js");
        // ruleid: berite.java.code-injection
        engine.eval("var x = " + expr + ";");
        // ok: berite.java.code-injection
        Object fixed = parser.parseExpression("1 + 2").getValue();
        // ok: berite.java.code-injection
        engine.eval("var x = 1;");
        // ok: berite.java.code-injection
        Object n = parser.parseExpression("#root * 2").getValue(Integer.parseInt(expr));
        return v;
    }

    @PostMapping("/rule")
    public Object rule(@RequestBody RuleForm form) {
        // ruleid: berite.java.code-injection
        return new GroovyShell().evaluate(form.getScript());
    }
}

class Ognls extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        // ruleid: berite.java.code-injection
        Object v = Ognl.getValue(req.getParameter("path"), context, root);
        // ok: berite.java.code-injection
        Object w = Ognl.getValue("user.name", context, root);
        // ok: berite.java.code-injection
        validator.eval(req.getParameter("path"));
    }
}
