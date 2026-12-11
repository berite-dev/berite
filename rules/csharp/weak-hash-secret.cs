// Test cases for berite.csharp.weak-hash-secret (opengrep --test). AGPL-3.0, see LICENSE.
using System.Security.Cryptography;
using System.Text;

public class Accounts
{
    public string HashPassword(string value)
    {
        // ruleid: berite.csharp.weak-hash-secret
        using var md5 = MD5.Create();
        return Convert.ToBase64String(md5.ComputeHash(Encoding.UTF8.GetBytes(value)));
    }

    public bool Check(string user, string password)
    {
        // ruleid: berite.csharp.weak-hash-secret
        var h = SHA1.HashData(Encoding.UTF8.GetBytes(password));
        return h.Length > 0;
    }

    public string Legacy(string pw)
    {
        // ruleid: berite.csharp.weak-hash-secret
        return FormsAuthentication.HashPasswordForStoringInConfigFile(pw, "MD5");
    }

    public string ETag(byte[] body)
    {
        // ok: berite.csharp.weak-hash-secret
        using var md5 = MD5.Create();
        return Convert.ToHexString(md5.ComputeHash(body));
    }

    public string HashToken(string token)
    {
        // ok: berite.csharp.weak-hash-secret
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
    }
}
