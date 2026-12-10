using System.Net;
using System.Net.Sockets;

namespace Feintlane.Engine;

/// <summary>
/// The API the user named, and the only place requests may go. Every request URL is built here and checked against the
/// target's scheme, host and port before it is sent.
/// </summary>
internal sealed class ScanTarget
{
    private ScanTarget(Uri origin, string pathPrefix)
    {
        Origin = origin;
        PathPrefix = pathPrefix;
    }

    /// <summary>The scheme, host and port every request goes to.</summary>
    public Uri Origin { get; }

    /// <summary>The path the target URL has before the API's own paths, such as <c>/v2</c>; empty when it has none.</summary>
    public string PathPrefix { get; }

    /// <summary>
    /// The target at <paramref name="url"/>. A host other than this machine or a private network needs
    /// <paramref name="ownershipConfirmed"/>: the user has said they may attack it.
    /// </summary>
    public static ScanTarget Create(string url, bool ownershipConfirmed)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var parsed)
            || parsed.Scheme is not ("http" or "https")
            || parsed.UserInfo.Length > 0 || parsed.Query.Length > 0 || parsed.Fragment.Length > 0)
        {
            throw new FeintlaneException(ErrorCatalog.TargetInvalid());
        }

        if (!ownershipConfirmed && !IsLocalOrPrivate(parsed))
            throw new FeintlaneException(ErrorCatalog.TargetNotConfirmed(parsed.IdnHost));

        return new ScanTarget(new Uri(parsed.GetLeftPart(UriPartial.Authority)), parsed.AbsolutePath.TrimEnd('/'));
    }

    /// <summary>
    /// The URL of <paramref name="pathAndQuery"/> on the target. The document's <paramref name="basePath"/> is put in front
    /// of it, unless the target URL already ends with it.
    /// </summary>
    public Uri Resolve(string basePath, string pathAndQuery)
    {
        ArgumentNullException.ThrowIfNull(basePath);
        ArgumentNullException.ThrowIfNull(pathAndQuery);

        if (!pathAndQuery.StartsWith('/'))
            throw new FeintlaneException(ErrorCatalog.RequestOutOfScope());

        var prefix = PathPrefix.EndsWith(basePath, StringComparison.Ordinal) ? PathPrefix : PathPrefix + basePath;
        if (!Uri.TryCreate($"{Origin.GetLeftPart(UriPartial.Authority)}{prefix}{pathAndQuery}", UriKind.Absolute, out var url) || !Contains(url))
            throw new FeintlaneException(ErrorCatalog.RequestOutOfScope());

        return url;
    }

    /// <summary>Whether <paramref name="url"/> is on the target: same scheme, host and port.</summary>
    public bool Contains(Uri url) =>
        url.IsAbsoluteUri
        && string.Equals(url.Scheme, Origin.Scheme, StringComparison.OrdinalIgnoreCase)
        && string.Equals(url.IdnHost, Origin.IdnHost, StringComparison.OrdinalIgnoreCase)
        && url.Port == Origin.Port;

    // Only names and addresses that cannot be someone else's server count: localhost, loopback, private and link-local
    // ranges. A host name is not resolved: a name that points at a private address today may not tomorrow.
    private static bool IsLocalOrPrivate(Uri url)
    {
        var host = url.IdnHost;
        if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase) || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase))
            return true;

        if (!IPAddress.TryParse(url.DnsSafeHost, out var address))
            return false;

        if (address.IsIPv4MappedToIPv6)
            address = address.MapToIPv4();

        if (IPAddress.IsLoopback(address))
            return true;

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
            return address.IsIPv6LinkLocal || address.IsIPv6UniqueLocal;

        var bytes = address.GetAddressBytes();
        return bytes[0] == 10
            || (bytes[0] == 172 && bytes[1] is >= 16 and <= 31)
            || (bytes[0] == 192 && bytes[1] == 168)
            || (bytes[0] == 169 && bytes[1] == 254);
    }
}
