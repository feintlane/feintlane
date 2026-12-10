using System.Diagnostics;
using Feintlane.Engine;
using Feintlane.Mapping;
using Feintlane.Tests.Engine;

namespace Feintlane.Tests.Findings;

/// <summary>
/// A finding's curl command, run by a real shell and a real curl, sends the API the same request the engine sent. The
/// API records both and the test compares them. POSIX shells only: on Windows the command is not meant for cmd or
/// PowerShell, and these tests return early.
/// </summary>
public sealed class CurlReplayTests
{
    private static readonly string[] ComparedHeaders = ["Authorization", "X-Api-Key", "Cookie", "Content-Type", "User-Agent", "X-Note"];

    [Theory]
    [InlineData("default", null)]
    [InlineData("keyed", null)]
    [InlineData("linked", null)]
    [InlineData("browser", null)]
    [InlineData("default", "POST")]
    [InlineData("anonymous", "HEAD")]
    public async Task The_curl_command_sends_the_same_request_the_engine_sent(string identityName, string? method)
    {
        if (OperatingSystem.IsWindows())
            return;

        var secret = Guid.NewGuid().ToString("N");
        var identities = IdentityParser.Parse($"Bearer {secret}", [$"keyed=header:X-Api-Key={secret}", $"linked=query:api_key={secret}", $"browser=cookie:session={secret}"]);
        var identity = identities.Single(candidate => candidate.Name == identityName);
        var request = method switch
        {
            "POST" => new ApiRequest("POST", "/orders?note=a%20b", [new("X-Note", "it's $HOME `id` \"quoted\"")], """{"note":"it's $HOME `id` \\"quoted\\""}""", MediaTypes.Json),
            "HEAD" => new ApiRequest("HEAD", "/orders", [], null, null),
            _ => new ApiRequest("GET", "/orders?page=2", [new("Cookie", "theme=dark")], null, null)
        };
        await using var api = await TargetApi.StartAsync(sockets: true);
        using var handler = DefaultHttpHandler.Create(new HttpEngineOptions());

        var finding = await FindingFixture.FindAsync(api, request, identity, identities, handler);
        await RunAsync(finding.Proof.Curl, finding.Proof.Variables.ToDictionary(variable => variable.Name, _ => secret));

        Assert.True(finding.Proof.CurlIsComplete);
        Assert.DoesNotContain(secret, finding.Proof.Curl, StringComparison.Ordinal);
        var (sent, replayed) = (api.Requests.ElementAt(0), api.Requests.ElementAt(1));
        Assert.Equal(sent.Method, replayed.Method);
        Assert.Equal(sent.Target, replayed.Target);
        Assert.Equal(sent.Body, replayed.Body);
        foreach (var header in ComparedHeaders)
            Assert.Equal(sent.Headers.GetValueOrDefault(header), replayed.Headers.GetValueOrDefault(header));
    }

    private static async Task RunAsync(string command, IReadOnlyDictionary<string, string> variables)
    {
        var start = new ProcessStartInfo("/bin/sh") { RedirectStandardOutput = true, RedirectStandardError = true };
        start.ArgumentList.Add("-c");
        start.ArgumentList.Add($"{command} --silent --show-error --max-time 10");
        foreach (var (name, value) in variables)
            start.Environment[name] = value;

        using var process = Process.Start(start)!;
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(20));

        Assert.True(process.ExitCode == 0, $"curl failed ({process.ExitCode}): {await error}");
        await output;
    }
}
