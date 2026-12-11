// Test cases for berite.csharp.regex-injection (opengrep --test). AGPL-3.0, see LICENSE.
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc;

public class FilterController : Controller
{
    public IActionResult Filter(string pattern, string text)
    {
        // ruleid: berite.csharp.regex-injection
        var re = new Regex(pattern);
        // ruleid: berite.csharp.regex-injection
        var hit = Regex.IsMatch("some text", "^" + pattern);
        // ok: berite.csharp.regex-injection
        var esc = new Regex(Regex.Escape(pattern));
        // ok: berite.csharp.regex-injection
        var plain = Regex.IsMatch(text, "^[a-z]+$");
        return Ok();
    }
}
