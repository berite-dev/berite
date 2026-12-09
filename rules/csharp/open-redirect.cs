// Test cases for berite.csharp.open-redirect (opengrep --test). AGPL-3.0, see LICENSE.
using Microsoft.AspNetCore.Mvc;

public class AccountController : Controller
{
    public IActionResult Login(string returnUrl)
    {
        // ruleid: berite.csharp.open-redirect
        return Redirect(returnUrl);
    }

    public IActionResult LoginSafe(string returnUrl)
    {
        if (Url.IsLocalUrl(returnUrl))
        {
            // ok: berite.csharp.open-redirect
            return Redirect(returnUrl);
        }
        // ok: berite.csharp.open-redirect
        return LocalRedirect(returnUrl);
    }

    public IActionResult Go(string page)
    {
        // ok: berite.csharp.open-redirect
        return Redirect("/help/" + page);
    }

    public IActionResult Next()
    {
        var target = Request.Query["next"].ToString();
        // ruleid: berite.csharp.open-redirect
        Response.Headers["Location"] = target;
        // ok: berite.csharp.open-redirect
        return Redirect(Url.IsLocalUrl(target) ? target : "/");
    }

    public IActionResult Callback(string code)
    {
        // ok: berite.csharp.open-redirect
        return Redirect(CallbackRedirect.BuildAuthorizedUrl(_settings, code));
    }

    public IActionResult SetLanguage(string returnUrl)
    {
        if (!Url.IsLocalUrl(returnUrl))
            returnUrl = "/";
        // ok: berite.csharp.open-redirect
        return Redirect(returnUrl);
    }

    public async Task<IActionResult> Cancel(LoginInput model)
    {
        var context = await _interaction.GetAuthorizationContextAsync(model.ReturnUrl);
        if (context != null)
        {
            // ok: berite.csharp.open-redirect
            return Redirect(model.ReturnUrl);
        }
        return Redirect("~/");
    }
}

public partial class Logout : System.Web.UI.Page
{
    protected void Page_Load(object sender, EventArgs e)
    {
        // ruleid: berite.csharp.open-redirect
        Response.Redirect(Request.QueryString["ReturnUrl"]);
        // ok: berite.csharp.open-redirect
        Response.Redirect("~/Default.aspx?msg=" + Request.QueryString["msg"]);
    }
}
