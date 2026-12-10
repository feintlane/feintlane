using System.Net;

namespace Feintlane.Engine;

/// <summary>The handler the engine sends through when the caller does not bring one of its own.</summary>
internal static class DefaultHttpHandler
{
    public static SocketsHttpHandler Create(HttpEngineOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        return new SocketsHttpHandler
        {
            // A redirect is reported, never followed: it could lead to a host the user did not name.
            AllowAutoRedirect = false,

            // Cookies belong to identities. A shared cookie jar would let one identity's session leak into another's
            // requests, and an authorization finding would then prove nothing.
            UseCookies = false,

            AutomaticDecompression = DecompressionMethods.All,
            ConnectTimeout = options.RequestTimeout,
            MaxConnectionsPerServer = options.MaxConcurrency,
            PooledConnectionLifetime = TimeSpan.FromMinutes(2)
        };
    }
}
