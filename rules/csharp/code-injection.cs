// Test cases for berite.csharp.code-injection (opengrep --test). AGPL-3.0, see LICENSE.
using System;
using Microsoft.AspNetCore.Mvc;
using Microsoft.CodeAnalysis.CSharp.Scripting;

public class PluginController : Controller
{
    private static readonly Dictionary<string, Type> Handlers = new() { ["csv"] = typeof(CsvExport) };

    public IActionResult Run(string type)
    {
        // ruleid: berite.csharp.code-injection
        var t = Type.GetType(type);
        var handler = Activator.CreateInstance(t);
        // ok: berite.csharp.code-injection
        var fixedType = Type.GetType("Exports.CsvExport");
        // ok: berite.csharp.code-injection
        var mapped = Handlers[type];
        return Ok();
    }

    public async Task<IActionResult> Calc(string expr)
    {
        // ruleid: berite.csharp.code-injection
        var result = await CSharpScript.EvaluateAsync<int>(expr);
        // ok: berite.csharp.code-injection
        var two = await CSharpScript.EvaluateAsync<int>("1 + 1");
        return Ok(result);
    }
}
