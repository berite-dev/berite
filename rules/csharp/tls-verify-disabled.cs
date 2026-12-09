// Test cases for berite.csharp.tls-verify-disabled (opengrep --test). AGPL-3.0, see LICENSE.
using System.Net;
using System.Net.Http;
using System.Net.Security;

public class Clients
{
    public HttpClient Make()
    {
        // ruleid: berite.csharp.tls-verify-disabled
        ServicePointManager.ServerCertificateValidationCallback += (sender, cert, chain, errors) => true;
        // ruleid: berite.csharp.tls-verify-disabled
        ServicePointManager.ServerCertificateValidationCallback = delegate { return true; };
        var handler = new HttpClientHandler();
        // ruleid: berite.csharp.tls-verify-disabled
        handler.ServerCertificateCustomValidationCallback = (m, c, ch, e) => { return true; };
        // ruleid: berite.csharp.tls-verify-disabled
        handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
        return new HttpClient(handler);
    }

    public HttpClient Pinned()
    {
        var handler = new HttpClientHandler();
        // ok: berite.csharp.tls-verify-disabled
        handler.ServerCertificateCustomValidationCallback = (m, c, ch, e) => e == SslPolicyErrors.None;
        // ok: berite.csharp.tls-verify-disabled
        handler.ServerCertificateCustomValidationCallback = (m, c, ch, e) => c.Thumbprint == PinnedThumbprint;
        return new HttpClient(handler);
    }
}
