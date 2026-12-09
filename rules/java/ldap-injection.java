// Test cases for berite.java.ldap-injection (opengrep --test). AGPL-3.0, see LICENSE.
package demo;

import javax.naming.directory.*;
import javax.servlet.http.*;
import org.springframework.ldap.core.LdapTemplate;
import org.springframework.web.bind.annotation.*;

@RestController
public class DirectoryController {
    private LdapTemplate ldapTemplate;
    private DirContext ctx;

    @GetMapping("/people")
    public Object people(@RequestParam String uid) throws Exception {
        // ruleid: berite.java.ldap-injection
        NamingEnumeration<SearchResult> r = ctx.search("ou=people,dc=example,dc=org", "(uid=" + uid + ")", new SearchControls());
        // ruleid: berite.java.ldap-injection
        ldapTemplate.search("ou=people", "(&(objectClass=person)(cn=" + uid + "))", mapper);
        // ok: berite.java.ldap-injection
        ldapTemplate.search("ou=people", "(cn=" + LdapEncoder.filterEncode(uid) + ")", mapper);
        // ok: berite.java.ldap-injection
        ctx.search("ou=people,dc=example,dc=org", "(uid={0})", new Object[] {uid}, new SearchControls());
        // ok: berite.java.ldap-injection
        repository.search(uid, 10);
        return r;
    }
}

class Login extends HttpServlet {
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        String user = req.getParameter("user");
        // ruleid: berite.java.ldap-injection
        Filter f = Filter.create("(uid=" + user + ")");
        // ruleid: berite.java.ldap-injection
        connection.search("dc=example,dc=org", SearchScope.SUB, "(mail=" + user + ")");
        // ok: berite.java.ldap-injection
        Filter g = Filter.createEqualityFilter("uid", user);
    }
}
