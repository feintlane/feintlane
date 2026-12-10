using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;

namespace Feintlane.Tests.Samples;

/// <summary>
/// The sample API is the ground truth every attack is measured against, so each hole is shown to be a hole and each
/// safe twin to be safe, with a request written by hand. When one of these fails, a missed or false finding is the
/// sample's fault, not the attack's.
/// </summary>
public sealed class VulnApiTests(VulnApiHost api) : IClassFixture<VulnApiHost>
{
    private static readonly TimeSpan Hour = TimeSpan.FromHours(1);

    private readonly HttpClient client = api.CreateClient();

    [Fact]
    public async Task The_app_serves_an_openapi_document_that_asks_for_a_bearer_token_where_the_code_promises_one()
    {
        using var document = JsonDocument.Parse(await client.GetStringAsync("/openapi/v1.json"));
        var paths = document.RootElement.GetProperty("paths");

        bool AsksForToken(string path) => paths.GetProperty(path).GetProperty("get").TryGetProperty("security", out _);

        Assert.True(AsksForToken("/orders"));
        Assert.True(AsksForToken("/invoices"));
        Assert.False(AsksForToken("/catalog"));
    }

    [Fact]
    public async Task Every_protected_endpoint_answers_a_valid_token()
    {
        var token = api.Token("alice", Hour);

        foreach (var path in new[] { "/orders", "/invoices", "/profile", "/addresses", "/payment-methods" })
            Assert.Equal(HttpStatusCode.OK, (await Get(path, token)).StatusCode);
    }

    [Theory]
    [InlineData("/orders", HttpStatusCode.Unauthorized)]
    [InlineData("/invoices", HttpStatusCode.OK)]
    [InlineData("/profile", HttpStatusCode.Unauthorized)]
    [InlineData("/addresses", HttpStatusCode.Unauthorized)]
    [InlineData("/payment-methods", HttpStatusCode.Unauthorized)]
    public async Task Only_the_endpoint_that_checks_no_token_answers_a_request_without_one(string path, HttpStatusCode expected) =>
        Assert.Equal(expected, (await Get(path, token: null)).StatusCode);

    [Theory]
    [InlineData("/orders", HttpStatusCode.Unauthorized)]
    [InlineData("/profile", HttpStatusCode.OK)]
    [InlineData("/addresses", HttpStatusCode.Unauthorized)]
    [InlineData("/payment-methods", HttpStatusCode.Unauthorized)]
    public async Task Only_the_endpoint_that_skips_the_signature_answers_a_token_with_changed_claims(string path, HttpStatusCode expected)
    {
        var parts = api.Token("alice", Hour).Split('.');
        var changed = $"{parts[0]}.{Payload("bob", Hour)}.{parts[2]}";

        Assert.Equal(expected, (await Get(path, changed)).StatusCode);
    }

    [Theory]
    [InlineData("/orders", HttpStatusCode.Unauthorized)]
    [InlineData("/profile", HttpStatusCode.Unauthorized)]
    [InlineData("/addresses", HttpStatusCode.OK)]
    [InlineData("/payment-methods", HttpStatusCode.Unauthorized)]
    public async Task Only_the_endpoint_that_skips_the_expiry_answers_an_expired_token(string path, HttpStatusCode expected) =>
        Assert.Equal(expected, (await Get(path, api.Token("alice", -Hour))).StatusCode);

    [Theory]
    [InlineData("/orders", HttpStatusCode.Unauthorized)]
    [InlineData("/profile", HttpStatusCode.Unauthorized)]
    [InlineData("/addresses", HttpStatusCode.Unauthorized)]
    [InlineData("/payment-methods", HttpStatusCode.OK)]
    public async Task Only_the_endpoint_that_accepts_alg_none_answers_an_unsigned_token(string path, HttpStatusCode expected)
    {
        var unsigned = $"{Base64Url.EncodeToString("""{"alg":"none","typ":"JWT"}"""u8)}.{Payload("alice", Hour)}.";

        Assert.Equal(expected, (await Get(path, unsigned)).StatusCode);
    }

    [Theory]
    [InlineData("/partners/catalog", true)]
    [InlineData("/catalog", false)]
    public async Task Only_the_partner_catalog_lets_any_origin_read_it_with_credentials(string path, bool open)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Add("Origin", "https://attacker.example");

        using var response = await client.SendAsync(request);

        Assert.Equal(open, response.Headers.TryGetValues("Access-Control-Allow-Origin", out var origins) && origins.Single() == "https://attacker.example");
        Assert.Equal(open, response.Headers.TryGetValues("Access-Control-Allow-Credentials", out var credentials) && credentials.Single() == "true");
    }

    [Theory]
    [InlineData("/exports/prices", false)]
    [InlineData("/prices", true)]
    public async Task Only_the_price_export_goes_out_without_security_headers(string path, bool hardened)
    {
        using var response = await client.GetAsync(path);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(hardened, response.Headers.Contains("X-Content-Type-Options"));
        Assert.Equal(hardened, response.Headers.Contains("Content-Security-Policy"));
        Assert.Equal(hardened, response.Headers.CacheControl?.NoStore == true);
    }

    [Theory]
    [InlineData("/reports/not-a-number", true)]
    [InlineData("/receipts/not-a-number", false)]
    public async Task Only_the_reports_endpoint_answers_a_malformed_id_with_a_stack_trace(string path, bool leaks)
    {
        using var response = await client.GetAsync(path);
        var body = await response.Content.ReadAsStringAsync();

        Assert.Equal(leaks, body.Contains("System.FormatException", StringComparison.Ordinal) && body.Contains("   at ", StringComparison.Ordinal));
        Assert.Equal(leaks ? HttpStatusCode.InternalServerError : HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Theory]
    [InlineData("/diagnostics/echo", true)]
    [InlineData("/diagnostics/ping", false)]
    public async Task Only_the_echo_endpoint_answers_trace_with_the_request_and_its_cookies(string path, bool echoes)
    {
        var cookie = $"session={Guid.NewGuid():N}";
        using var request = new HttpRequestMessage(HttpMethod.Trace, path);
        request.Headers.Add("Cookie", cookie);

        using var response = await client.SendAsync(request);

        Assert.Equal(echoes, (await response.Content.ReadAsStringAsync()).Contains(cookie, StringComparison.Ordinal));
        Assert.Equal(echoes ? HttpStatusCode.OK : HttpStatusCode.MethodNotAllowed, response.StatusCode);
    }

    private async Task<HttpResponseMessage> Get(string path, string? token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        if (token is not null)
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

        return await client.SendAsync(request);
    }

    private static string Payload(string subject, TimeSpan lifetime) =>
        Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(new { sub = subject, exp = TimeProvider.System.GetUtcNow().Add(lifetime).ToUnixTimeSeconds() }));
}
