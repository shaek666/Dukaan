using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Dukaan.Infrastructure.Security.Jwt;

public static class JwtFromScratch
{
    public static string GenerateToken(object payload, string secret)
    {
        var header = new
        {
            alg = "HS256",
            typ = "JWT"
        };

        string headerJson = JsonSerializer.Serialize(header);
        string payloadJson = JsonSerializer.Serialize(payload);

        string headerEncoded = Base64UrlEncode(Encoding.UTF8.GetBytes(headerJson));
        string payloadEncoded = Base64UrlEncode(Encoding.UTF8.GetBytes(payloadJson));

        string unsignedToken = $"{headerEncoded}.{payloadEncoded}";

        string signature = CreateSignature(unsignedToken, secret);

        return $"{unsignedToken}.{signature}";
    }

    private static string CreateSignature(string data, string secret)
    {
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
        var hash = hmac.ComputeHash(Encoding.UTF8.GetBytes(data));
        return Base64UrlEncode(hash);
    }

    private static string Base64UrlEncode(byte[] bytes)
    {
        return Convert.ToBase64String(bytes)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
    }
}