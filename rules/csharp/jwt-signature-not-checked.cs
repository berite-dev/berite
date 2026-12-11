// Test cases for berite.csharp.jwt-signature-not-checked (opengrep --test). AGPL-3.0, see LICENSE.
using Microsoft.IdentityModel.Tokens;

public class Auth
{
    public void Configure(JwtBearerOptions options, SecurityKey key)
    {
        // ruleid: berite.csharp.jwt-signature-not-checked
        options.TokenValidationParameters = new TokenValidationParameters { ValidateIssuer = true, RequireSignedTokens = false };
        // ok: berite.csharp.jwt-signature-not-checked
        options.TokenValidationParameters = new TokenValidationParameters { ValidateIssuerSigningKey = true, IssuerSigningKey = key };
        var p = new TokenValidationParameters();
        // ruleid: berite.csharp.jwt-signature-not-checked
        p.SignatureValidator = (token, parameters) => new JwtSecurityToken(token);
        // ok: berite.csharp.jwt-signature-not-checked
        p.RequireSignedTokens = true;
    }
}
