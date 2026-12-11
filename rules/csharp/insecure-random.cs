// Test cases for berite.csharp.insecure-random (opengrep --test). AGPL-3.0, see LICENSE.
using System.Security.Cryptography;

public class Tokens
{
    private static readonly Random _random = new Random();

    public void Reset(User user)
    {
        // ruleid: berite.csharp.insecure-random
        user.ResetCode = _random.Next(100000, 999999).ToString();
        // ok: berite.csharp.insecure-random
        user.ResetCode = RandomNumberGenerator.GetInt32(100000, 999999).ToString();
    }

    public string GeneratePassword(int length)
    {
        var chars = new char[length];
        for (int i = 0; i < length; i++)
        {
            // ruleid: berite.csharp.insecure-random
            chars[i] = Alphabet[Random.Shared.Next(Alphabet.Length)];
        }
        return new string(chars);
    }

    public int PickColor()
    {
        // ok: berite.csharp.insecure-random
        var delay = new Random().Next(10, 50);
        return delay;
    }

    public string GenerateTestPin(Faker faker)
    {
        // ok: berite.csharp.insecure-random
        return faker.Random.Int(1000, 9999).ToString();
    }

    public string GenerateDigitCode(int length)
    {
        using var random = new SecureRandomGenerator();
        // ok: berite.csharp.insecure-random
        return random.Next(10).ToString();
    }

    public string GenerateResetToken()
    {
        var rnd = new Random();
        // ruleid: berite.csharp.insecure-random
        return rnd.Next().ToString("x8");
    }
}
