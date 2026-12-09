// Test cases for berite.csharp.ldap-injection (opengrep --test). AGPL-3.0, see LICENSE.
using System.DirectoryServices;
using Microsoft.AspNetCore.Mvc;

public class DirectoryController : Controller
{
    public IActionResult Find(string user)
    {
        var searcher = new DirectorySearcher(new DirectoryEntry("LDAP://dc.example.test"));
        // ruleid: berite.csharp.ldap-injection
        searcher.Filter = "(&(objectClass=user)(sAMAccountName=" + user + "))";
        // ok: berite.csharp.ldap-injection
        searcher.Filter = "(&(objectClass=user)(sAMAccountName=" + EscapeLdapSafe(user) + "))";
        // ruleid: berite.csharp.ldap-injection
        var s2 = new DirectorySearcher($"(mail={user})");
        // ok: berite.csharp.ldap-injection
        var s3 = new DirectorySearcher("(objectClass=group)");
        return View();
    }
}
