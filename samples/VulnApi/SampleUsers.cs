namespace VulnApi;

/// <summary>The subjects the sample's tokens are issued to.</summary>
internal static class SampleUsers
{
    public const string Alice = "alice";

    public const string Bob = "bob";

    /// <summary>An account that may read every customer's tickets, as a help desk does.</summary>
    public const string Support = "support";

    /// <summary>The one account the admin endpoints are for.</summary>
    public const string Admin = "admin";
}
