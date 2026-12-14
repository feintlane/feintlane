namespace Feintlane.Probes;

/// <summary>Every attack Feintlane has. A new attack is added here, and nowhere else.</summary>
internal static class ProbeCatalog
{
    public static IReadOnlyList<IProbe> All { get; } =
    [
        new OtherUsersObjectProbe(),
        new CredentialsNotCheckedProbe(),
        new InvalidSignatureAcceptedProbe(),
        new ExpiredTokenAcceptedProbe(),
        new UnsignedTokenAcceptedProbe(),
        new AdminFunctionProbe(),
        new CorsAnyOriginProbe(),
        new MissingSecurityHeadersProbe(),
        new StackTraceLeakProbe(),
        new TraceEchoProbe()
    ];
}
