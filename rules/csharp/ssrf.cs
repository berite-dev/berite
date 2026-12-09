// Test cases for berite.csharp.ssrf (opengrep --test). AGPL-3.0, see LICENSE.
using System.Net;
using System.Net.Http;
using Microsoft.AspNetCore.Mvc;

public class PreviewController : Controller
{
    private readonly HttpClient _httpClient;
    private readonly IOrderRepository _orders;

    public async Task<IActionResult> Fetch(string url)
    {
        // ruleid: berite.csharp.ssrf
        var body = await _httpClient.GetStringAsync(url);
        // ruleid: berite.csharp.ssrf
        var req = WebRequest.Create(url);
        // ruleid: berite.csharp.ssrf
        var host = await _httpClient.GetAsync($"https://{url}/status");
        // ok: berite.csharp.ssrf
        var item = await _httpClient.GetAsync($"https://api.example.test/items/{url}");
        // ok: berite.csharp.ssrf
        var other = await _httpClient.GetAsync("https://api.example.test/items/" + url);
        // ok: berite.csharp.ssrf
        var order = await _orders.GetAsync(url);
        return Content(body);
    }

    public string Old()
    {
        using var wc = new WebClient();
        // ruleid: berite.csharp.ssrf
        return wc.DownloadString(Request.Query["feed"]);
    }
}
