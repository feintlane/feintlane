using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace VulnApi;

/// <summary>
/// Issues and checks HS256 tokens. Written by hand on purpose: the holes in this API are the mistakes hand-written token
/// checks make, and a library would not let us make them.
/// </summary>
internal sealed class BearerTokens(TimeProvider time)
{
    private const string Algorithm = "HS256";

    // A new key on every run: a token is good only for the process that issued it, and no key sits in the repository.
    private readonly byte[] key = RandomNumberGenerator.GetBytes(32);

    public string Issue(string subject, TimeSpan lifetime)
    {
        var header = Base64Url.EncodeToString("""{"alg":"HS256","typ":"JWT"}"""u8);
        var expires = time.GetUtcNow().Add(lifetime).ToUnixTimeSeconds();
        var payload = Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(new { sub = subject, exp = expires }));

        return $"{header}.{payload}.{Base64Url.EncodeToString(Sign(header, payload))}";
    }

    /// <summary>The token's subject, or <see langword="null"/> when the check, with its <paramref name="flaw"/>, refuses it.</summary>
    public string? Subject(string token, TokenFlaw flaw)
    {
        var parts = token.Split('.');
        if (parts.Length != 3)
            return null;

        try
        {
            using var header = JsonDocument.Parse(Base64Url.DecodeFromChars(parts[0]));
            using var payload = JsonDocument.Parse(Base64Url.DecodeFromChars(parts[1]));

            var algorithm = Text(header.RootElement, "alg");
            var signed = algorithm switch
            {
                Algorithm => flaw == TokenFlaw.SkipsSignature || HasValidSignature(parts),
                _ when string.Equals(algorithm, "none", StringComparison.OrdinalIgnoreCase) => flaw == TokenFlaw.AcceptsAlgNone,
                _ => false
            };

            if (!signed || (flaw != TokenFlaw.SkipsExpiry && !IsUnexpired(payload.RootElement)))
                return null;

            return Text(payload.RootElement, "sub");
        }
        catch (Exception exception) when (exception is FormatException or JsonException)
        {
            return null;
        }
    }

    private bool HasValidSignature(string[] parts) =>
        CryptographicOperations.FixedTimeEquals(Sign(parts[0], parts[1]), Base64Url.DecodeFromChars(parts[2]));

    private bool IsUnexpired(JsonElement payload) =>
        payload.ValueKind == JsonValueKind.Object
        && payload.TryGetProperty("exp", out var expires)
        && expires.TryGetInt64(out var seconds)
        && seconds > time.GetUtcNow().ToUnixTimeSeconds();

    private byte[] Sign(string header, string payload) =>
        HMACSHA256.HashData(key, Encoding.ASCII.GetBytes($"{header}.{payload}"));

    private static string? Text(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object
        && element.TryGetProperty(name, out var value)
        && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
}
