// Test cases for berite.rust.cookie-insecure (opengrep --test). AGPL-3.0, see LICENSE.
use cookie::Cookie;

fn session_cookie(id: String) -> Cookie<'static> {
    // ruleid: berite.rust.cookie-insecure
    Cookie::build(("session", id)).path("/").secure(false).http_only(true).build()
}

fn remember(jar: &CookieJar<'_>, token: String) {
    let mut c = Cookie::new("remember", token);
    // ruleid: berite.rust.cookie-insecure
    c.set_http_only(false);
    // ok: berite.rust.cookie-insecure
    c.set_secure(true);
    jar.add_private(c);
}

fn actix_cookie(v: String) -> actix_web::cookie::Cookie<'static> {
    // ok: berite.rust.cookie-insecure
    actix_web::cookie::Cookie::build("sid", v).secure(true).http_only(true).same_site(SameSite::Lax).finish()
}
