// Test cases for berite.csharp.reflected-xss (opengrep --test). AGPL-3.0, see LICENSE.
using System.Web;
using Microsoft.AspNetCore.Html;
using Microsoft.AspNetCore.Mvc;

public class GreetController : Controller
{
    public IActionResult Hello(string name)
    {
        // ruleid: berite.csharp.reflected-xss
        return Content("<h1>Hello " + name + "</h1>", "text/html");
    }

    public IActionResult Plain(string name)
    {
        // ok: berite.csharp.reflected-xss
        return Content("Hello " + name);
    }

    public IHtmlContent Badge(string label)
    {
        // ruleid: berite.csharp.reflected-xss
        return new HtmlString("<span>" + label + "</span>");
    }

    public IHtmlContent BadgeSafe(string label)
    {
        // ok: berite.csharp.reflected-xss
        return new HtmlString("<span>" + HtmlEncoder.Default.Encode(label) + "</span>");
    }
}

public partial class Search : System.Web.UI.Page
{
    protected void Page_Load(object sender, EventArgs e)
    {
        string q = Request.QueryString["q"];
        // ruleid: berite.csharp.reflected-xss
        Response.Write("Results for " + q);
        // ruleid: berite.csharp.reflected-xss
        lblMessage.Text = "No results for " + q;
        // ok: berite.csharp.reflected-xss
        lblMessage.Text = "No results for " + Server.HtmlEncode(q);
        // ok: berite.csharp.reflected-xss
        txtQuery.Text = q;
        // ok: berite.csharp.reflected-xss
        lblDigest.Text = ComputeDigest(q);
    }
}

public class Lookup : IHttpHandler
{
    public void ProcessRequest(HttpContext context)
    {
        string term = context.Request.QueryString["term"];
        context.Response.ContentType = "text/plain";
        // ok: berite.csharp.reflected-xss
        context.Response.Write("[\"" + term + "\"]");
    }
}
