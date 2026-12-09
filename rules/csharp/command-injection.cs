// Test cases for berite.csharp.command-injection (opengrep --test). AGPL-3.0, see LICENSE.
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

[ApiController]
public class ToolsController
{
    [HttpGet("ping")]
    public IActionResult Ping(string host)
    {
        // ruleid: berite.csharp.command-injection
        Process.Start("cmd.exe", "/c ping " + host);
        var psi = new ProcessStartInfo("ping");
        // ruleid: berite.csharp.command-injection
        psi.Arguments = $"-n 1 {host}";
        // ok: berite.csharp.command-injection
        psi.ArgumentList.Add(host);
        // ok: berite.csharp.command-injection
        Process.Start("ping", "-n 1 localhost");
        return new OkResult();
    }

    [HttpPost("convert")]
    public IActionResult Convert([FromBody] Job job)
    {
        // ruleid: berite.csharp.command-injection
        var p = new ProcessStartInfo { FileName = job.Tool, UseShellExecute = false };
        return new OkResult();
    }
}

public class Backup
{
    public void Run(string dir)
    {
        // ok: berite.csharp.command-injection
        Process.Start("tar", "czf backup.tgz " + dir);
    }
}

public partial class Admin : System.Web.UI.Page
{
    protected void Run_Click(object sender, EventArgs e)
    {
        // ruleid: berite.csharp.command-injection
        Process.Start(Request.Form["cmd"]);
    }
}
