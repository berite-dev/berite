// Test cases for berite.csharp.weak-cipher (opengrep --test). AGPL-3.0, see LICENSE.
using System.Security.Cryptography;

public class Vault
{
    public byte[] Old(byte[] data, byte[] key)
    {
        // ruleid: berite.csharp.weak-cipher
        using var des = DES.Create();
        // ruleid: berite.csharp.weak-cipher
        var tdes = new TripleDESCryptoServiceProvider();
        using var aes = Aes.Create();
        // ruleid: berite.csharp.weak-cipher
        aes.Mode = CipherMode.ECB;
        // ruleid: berite.csharp.weak-cipher
        return aes.EncryptEcb(data, PaddingMode.PKCS7);
    }

    public byte[] Good(byte[] data, byte[] key)
    {
        using var aes = Aes.Create();
        // ok: berite.csharp.weak-cipher
        aes.Mode = CipherMode.CBC;
        // ok: berite.csharp.weak-cipher
        using var gcm = new AesGcm(key, 16);
        return data;
    }
}
