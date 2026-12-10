using System.Reflection;

namespace Feintlane;

/// <summary>What Feintlane says about itself on the wire.</summary>
internal static class ProductInfo
{
    /// <summary>The engine's version, without the commit it was built from.</summary>
    public static string Version { get; } = ReadVersion();

    /// <summary>Feintlane names itself in every request it sends, so its traffic is never mistaken for someone else's.</summary>
    public static string UserAgent { get; } = $"Feintlane/{Version} (+https://github.com/feintlane/feintlane)";

    private static string ReadVersion()
    {
        var version = typeof(ProductInfo).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "0.0.0";
        var metadata = version.IndexOf('+', StringComparison.Ordinal);
        return metadata < 0 ? version : version[..metadata];
    }
}
