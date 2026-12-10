namespace Feintlane.Engine;

/// <summary>Which HTTP methods a scan may send.</summary>
internal enum SafetyMode
{
    /// <summary>Only methods that change nothing: GET, HEAD, OPTIONS and TRACE. The default.</summary>
    Safe,

    /// <summary>Every method, including those that create, change or delete data. Only against a copy you can throw away.</summary>
    Full
}
