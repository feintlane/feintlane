using System.Buffers.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Feintlane.Engine;

namespace Feintlane.Probes;

/// <summary>Reads and writes the JSON Web Tokens identities carry, so attacks can forge variations of them.</summary>
internal static class JsonWebToken
{
    /// <summary>A claim added to every forged token, so it differs from the real one and shows where it came from.</summary>
    public const string ForgedClaim = "feintlane";

    /// <summary>The bearer token of <paramref name="identity"/>, if it has one that is a JSON Web Token.</summary>
    public static (JsonObject Header, JsonObject Payload, string HeaderSegment)? Read(Identity identity)
    {
        if (identity.Credential is not { Location: CredentialLocation.Header } credential
            || !credential.Name.Equals("Authorization", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var value = credential.Value.Reveal();
        if (!value.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            return null;

        var segments = value["Bearer ".Length..].Split('.');
        if (segments.Length != 3)
            return null;

        try
        {
            return JsonNode.Parse(Base64Url.DecodeFromChars(segments[0])) is JsonObject header
                && JsonNode.Parse(Base64Url.DecodeFromChars(segments[1])) is JsonObject payload
                ? (header, payload, segments[0])
                : null;
        }
        catch (Exception exception) when (exception is FormatException or JsonException)
        {
            return null;
        }
    }

    /// <summary>Whether the token's <c>exp</c> claim is at or before <paramref name="now"/>.</summary>
    public static bool IsExpired(JsonObject payload, DateTimeOffset now) =>
        payload["exp"] is JsonValue expires && expires.TryGetValue<long>(out var seconds) && seconds <= now.ToUnixTimeSeconds();

    /// <summary>The identity's first token that has not expired, with the identity.</summary>
    public static (Identity Identity, JsonObject Header, JsonObject Payload, string HeaderSegment)? FirstValid(ProbeContext context)
    {
        foreach (var identity in context.Identities)
        {
            if (Read(identity) is { } token && !IsExpired(token.Payload, context.Time.GetUtcNow()))
                return (identity, token.Header, token.Payload, token.HeaderSegment);
        }

        return null;
    }

    /// <summary>The claims of <paramref name="payload"/> with <see cref="ForgedClaim"/> added, as a token segment.</summary>
    public static string ForgedPayload(JsonObject payload)
    {
        var forged = payload.DeepClone().AsObject();
        forged[ForgedClaim] = "forged";
        return Encode(forged);
    }

    public static string Encode(JsonNode node) => Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(node));
}
