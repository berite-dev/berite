// Test cases for berite.java.cookie-insecure (opengrep --test). AGPL-3.0, see LICENSE.
package demo;

import javax.servlet.http.*;
import org.springframework.http.ResponseCookie;

class Cookies {
    void set(HttpServletResponse resp, String sid) {
        Cookie c = new Cookie("SID", sid);
        // ruleid: berite.java.cookie-insecure
        c.setSecure(false);
        // ruleid: berite.java.cookie-insecure
        c.setHttpOnly(false);
        // ok: berite.java.cookie-insecure
        c.setSecure(true);
        resp.addCookie(c);
        // ruleid: berite.java.cookie-insecure
        ResponseCookie rc = ResponseCookie.from("SID", sid).path("/").secure(false).build();
        // ok: berite.java.cookie-insecure
        ResponseCookie ok = ResponseCookie.from("SID", sid).path("/").secure(true).httpOnly(true).build();
        // ok: berite.java.cookie-insecure
        connector.setSecure(false);
    }

    CookieSerializer serializer() {
        DefaultCookieSerializer s = new DefaultCookieSerializer();
        // ruleid: berite.java.cookie-insecure
        s.setUseSecureCookie(false);
        return s;
    }
}
