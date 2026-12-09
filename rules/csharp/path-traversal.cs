// Test cases for berite.csharp.path-traversal (opengrep --test). AGPL-3.0, see LICENSE.
using System.IO;
using Microsoft.AspNetCore.Mvc;

public class FilesController : ControllerBase
{
    [HttpGet("download")]
    public IActionResult Download(string file)
    {
        var path = Path.Combine("/srv/files", file);
        // ruleid: berite.csharp.path-traversal
        var bytes = System.IO.File.ReadAllBytes(path);
        // ruleid: berite.csharp.path-traversal
        return PhysicalFile(path, "application/octet-stream");
    }

    [HttpGet("safe")]
    public IActionResult Safe(string file)
    {
        var path = Path.Combine("/srv/files", Path.GetFileName(file));
        // ok: berite.csharp.path-traversal
        return PhysicalFile(path, "application/octet-stream");
    }

    [HttpDelete("{name}")]
    public IActionResult Delete(string name)
    {
        // ruleid: berite.csharp.path-traversal
        System.IO.File.Delete("/srv/uploads/" + name);
        // ok: berite.csharp.path-traversal
        System.IO.File.Delete("/srv/uploads/last.tmp");
        return Ok();
    }

    [HttpPost("upload")]
    public async Task<IActionResult> Upload(IFormFile upload)
    {
        // ruleid: berite.csharp.path-traversal
        using var stream = new FileStream(Path.Combine("/srv/uploads", upload.FileName), FileMode.Create);
        // ok: berite.csharp.path-traversal
        using var safe = new FileStream(Path.Combine("/srv/uploads", Path.GetFileName(upload.FileName)), FileMode.Create);
        return Ok();
    }
}

public partial class Viewer : System.Web.UI.Page
{
    protected void Page_Load(object sender, EventArgs e)
    {
        // ruleid: berite.csharp.path-traversal
        Response.TransmitFile(Server.MapPath("~/docs/" + Request.QueryString["doc"]));
    }
}
