using Feintlane.Engine;

namespace Feintlane.Tests.Engine;

public sealed class ScanTargetTests
{
    [Theory]
    [InlineData("http://localhost:5080")]
    [InlineData("http://app.localhost")]
    [InlineData("http://127.0.0.1")]
    [InlineData("http://[::1]:8080")]
    [InlineData("http://10.1.2.3")]
    [InlineData("http://172.16.0.1")]
    [InlineData("http://192.168.1.10/api")]
    [InlineData("https://[fd00::1]")]
    public void A_target_on_this_machine_or_a_private_network_needs_no_confirmation(string url) =>
        Assert.NotNull(ScanTarget.Create(url, ownershipConfirmed: false));

    [Theory]
    [InlineData("https://api.example.com", "api.example.com")]
    [InlineData("http://172.32.0.1", "172.32.0.1")]
    [InlineData("http://192.0.2.10:8080", "192.0.2.10")]
    public void Any_other_target_is_refused_until_the_user_confirms_they_may_attack_it(string url, string host)
    {
        var error = Assert.Throws<FeintlaneException>(() => ScanTarget.Create(url, ownershipConfirmed: false)).Error;

        Assert.Equal(ErrorCodes.TargetNotConfirmed, error.Code);
        Assert.Contains(host, error.Message, StringComparison.Ordinal);
        Assert.NotNull(ScanTarget.Create(url, ownershipConfirmed: true));
    }

    [Theory]
    [InlineData("")]
    [InlineData("localhost:5080")]
    [InlineData("/api")]
    [InlineData("ftp://localhost")]
    [InlineData("http://user:{0}@localhost")]
    [InlineData("http://localhost/?key={0}")]
    [InlineData("http://localhost/#{0}")]
    public void A_target_that_is_not_a_plain_http_url_is_refused_without_repeating_it(string url)
    {
        var secret = Guid.NewGuid().ToString("N");

        var error = Assert.Throws<FeintlaneException>(() => ScanTarget.Create(string.Format(url, secret), ownershipConfirmed: true)).Error;

        Assert.Equal(ErrorCodes.TargetInvalid, error.Code);
        Assert.DoesNotContain(secret, error.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("http://localhost:5080", "", "/orders?page=2", "http://localhost:5080/orders?page=2")]
    [InlineData("http://localhost", "/api", "/pets/1", "http://localhost/api/pets/1")]
    [InlineData("http://localhost/api", "/api", "/pets", "http://localhost/api/pets")]
    [InlineData("http://localhost/v2/", "/api", "/pets", "http://localhost/v2/api/pets")]
    public void A_path_is_put_on_the_target_after_the_documents_base_path(string target, string basePath, string path, string expected) =>
        Assert.Equal(new Uri(expected), ScanTarget.Create(target, ownershipConfirmed: false).Resolve(basePath, path));

    [Theory]
    [InlineData("")]
    [InlineData("orders")]
    [InlineData("http://evil.example/orders")]
    public void A_path_that_does_not_start_at_the_target_is_refused(string path) =>
        Assert.Equal(ErrorCodes.RequestOutOfScope, Assert.Throws<FeintlaneException>(() => ScanTarget.Create("http://localhost", false).Resolve("", path)).Error.Code);
}
