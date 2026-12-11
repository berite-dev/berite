// Test cases for berite.csharp.hardcoded-secret (opengrep --test). AGPL-3.0, see LICENSE.
using System.Net;
using System.Text;
using Microsoft.IdentityModel.Tokens;

public class Settings
{
    // ruleid: berite.csharp.hardcoded-secret
    private const string ApiKey = "q8Zr41xLmPw0Tb7Kd2Vn";
    // ok: berite.csharp.hardcoded-secret
    private const string PasswordField = "password";
    // ok: berite.csharp.hardcoded-secret
    internal const string ReadablePassword = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    // ok: berite.csharp.hardcoded-secret
    public string ClientSecret { get; set; } = "";
    // ruleid: berite.csharp.hardcoded-secret
    private static readonly string clientSecret = "Zx81kQp0vLm2Rt7Yw4Nc";

    public SymmetricSecurityKey Key()
    {
        // ruleid: berite.csharp.hardcoded-secret
        return new SymmetricSecurityKey(Encoding.UTF8.GetBytes("my-signing-key-value-1234"));
    }

    public SymmetricSecurityKey KeyFromConfig(IConfiguration config)
    {
        // ok: berite.csharp.hardcoded-secret
        return new SymmetricSecurityKey(Encoding.UTF8.GetBytes(config["Jwt:Key"]));
    }

    public void Connect()
    {
        // ruleid: berite.csharp.hardcoded-secret
        var conn = new SqlConnection("Server=db.local;Database=shop;User Id=app;Password=Pa55w0rd!x;");
        // ok: berite.csharp.hardcoded-secret
        var conn2 = new SqlConnection("Server=db.local;Database=shop;Integrated Security=true;");
        // ruleid: berite.csharp.hardcoded-secret
        var cred = new NetworkCredential("svc-backup", "Backup2024!");
    }
}
