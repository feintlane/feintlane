using System.Diagnostics;

namespace Feintlane.Engine;

/// <summary>
/// The engine's traces: one span per request, tagged with the method, the path without its query, the identity's name and
/// the status. It costs nothing when no listener is attached.
/// </summary>
internal static class EngineTelemetry
{
    public const string SourceName = "Feintlane";

    public static ActivitySource Source { get; } = new(SourceName, ProductInfo.Version);
}
