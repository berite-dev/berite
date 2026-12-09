// Test cases for berite.csharp.xpath-injection (opengrep --test). AGPL-3.0, see LICENSE.
using System.Xml;
using Microsoft.AspNetCore.Mvc;

public class CatalogController : Controller
{
    private readonly XmlDocument _doc;

    public IActionResult Price(string sku)
    {
        // ruleid: berite.csharp.xpath-injection
        var node = _doc.SelectSingleNode("/catalog/item[@sku='" + sku + "']/price");
        // ok: berite.csharp.xpath-injection
        var all = _doc.SelectNodes("/catalog/item/price");
        // ok: berite.csharp.xpath-injection
        var names = all.Cast<XmlNode>().Select(n => n.InnerText + sku);
        return Content(node.InnerText);
    }
}

public partial class Login : System.Web.UI.Page
{
    protected void Submit_Click(object sender, EventArgs e)
    {
        var nav = doc.CreateNavigator();
        // ruleid: berite.csharp.xpath-injection
        var ok = nav.Evaluate("count(//user[name='" + txtUser.Text + "'])");
    }
}
