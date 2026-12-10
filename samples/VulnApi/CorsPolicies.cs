namespace VulnApi;

/// <summary>The names of the two CORS policies: one trusts every origin, the other a single front end.</summary>
internal static class CorsPolicies
{
    public const string AnyOrigin = "any-origin";

    public const string AllowList = "allow-list";

    public const string TrustedOrigin = "https://shop.example.com";
}
