// Test cases for berite.csharp.cookie-insecure (opengrep --test). AGPL-3.0, see LICENSE.
using System.Web;
using Microsoft.AspNetCore.Http;

public class Prefs
{
    public void Save(HttpResponse response, string theme)
    {
        // ruleid: berite.csharp.cookie-insecure
        response.Cookies.Append("theme", theme, new CookieOptions { HttpOnly = false, Secure = true });
        // ok: berite.csharp.cookie-insecure
        response.Cookies.Append("sid", theme, new CookieOptions { HttpOnly = true, Secure = true });
    }

    public void Configure(CookieAuthenticationOptions options)
    {
        // ruleid: berite.csharp.cookie-insecure
        options.Cookie.SecurePolicy = CookieSecurePolicy.None;
        // ok: berite.csharp.cookie-insecure
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    }

    public void Legacy(string user)
    {
        // ruleid: berite.csharp.cookie-insecure
        var c = new HttpCookie("user", user);
        System.Web.HttpContext.Current.Response.Cookies.Add(c);
        // ok: berite.csharp.cookie-insecure
        var d = new HttpCookie("session", user);
        d.HttpOnly = true;
        d.Secure = true;
    }
}
