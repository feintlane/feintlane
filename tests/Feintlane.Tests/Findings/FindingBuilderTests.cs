using Feintlane.Engine;
using Feintlane.Findings;
using Feintlane.Mapping;
using Feintlane.Tests.Engine;

namespace Feintlane.Tests.Findings;

public sealed class FindingBuilderTests
{
    private readonly string secret = Guid.NewGuid().ToString("N");

    [Fact]
    public async Task A_finding_carries_the_attack_the_endpoint_the_identity_and_the_answer()
    {
        var identities = IdentityParser.Parse($"Bearer {secret}", []);
        await using var api = await TargetApi.StartAsync();

        var finding = await FindingFixture.FindAsync(api, Get("/orders"), identities[1], identities);

        Assert.Equal(FindingFixture.Attack.Id, finding.AttackId);
        Assert.Equal(ApiRisk.SecurityMisconfiguration, finding.Risk);
        Assert.Equal(Severity.Low, finding.Severity);
        Assert.Equal("GET /orders", finding.Endpoint);
        Assert.Equal(IdentityParser.DefaultName, finding.Identity);
        Assert.Equal(200, finding.Proof.StatusCode);
        Assert.Equal("ok", finding.Proof.ResponseExcerpt);
        Assert.Equal(
            $"curl -i http://localhost/orders -A '{ProductInfo.UserAgent}' -H 'Authorization: Bearer '\"$FEINTLANE_DEFAULT\"",
            finding.Proof.Curl);
        Assert.Equal("FEINTLANE_DEFAULT", Assert.Single(finding.Proof.Variables).Name);
    }

    [Fact]
    public async Task A_credential_the_api_echoes_back_is_masked_in_the_finding()
    {
        var identities = IdentityParser.Parse($"Bearer {secret}", [$"keyed=header:X-Api-Key={secret}x", $"browser=cookie:session={secret}y"]);
        await using var api = await TargetApi.StartAsync();

        // Sequential: one finding per identity, each echoing that identity's credential.
        foreach (var identity in identities.Skip(1))
        {
            var finding = await FindingFixture.FindAsync(api, Get("/echo"), identity, identities);

            Assert.DoesNotContain(secret, finding.ToString(), StringComparison.Ordinal);
            Assert.DoesNotContain(secret, finding.Proof.Curl + finding.Proof.ResponseExcerpt, StringComparison.Ordinal);
            Assert.Contains($"${{{SecretMasker.VariableName(identity.Name)}}}", finding.Proof.ResponseExcerpt, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task A_token_forged_from_a_real_one_is_masked_and_the_curl_is_marked_incomplete()
    {
        var segment = new string('s', 20) + secret;
        var token = $"eyJhbGciOiJIUzI1NiJ9.{segment}payload.{segment}signature";
        var identities = IdentityParser.Parse($"Bearer {token}", []);
        var forged = $"eyJhbGciOiJIUzI1NiJ9.e30.{segment}signature";
        await using var api = await TargetApi.StartAsync();

        var finding = await FindingFixture.FindAsync(api, Get("/orders", new KeyValuePair<string, string>("Authorization", $"Bearer {forged}")), Identity.Anonymous, identities);

        Assert.False(finding.Proof.CurlIsComplete);
        Assert.DoesNotContain(secret, finding.Proof.Curl, StringComparison.Ordinal);
        // Every long segment of the real token is masked, the header too: together they would rebuild it.
        Assert.Contains($"Bearer {Secret.Mask}.e30.{Secret.Mask}", finding.Proof.Curl, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_cookie_the_api_sets_shows_its_name_and_never_its_value()
    {
        await using var api = await TargetApi.StartAsync();

        var finding = await FindingFixture.FindAsync(api, Get("/session"), Identity.Anonymous, [Identity.Anonymous]);

        var cookie = Assert.Single(finding.Proof.ResponseHeaders, header => header.Key == "Set-Cookie").Value;
        Assert.Equal($"session={Secret.Mask}; path=/; httponly", cookie);
    }

    [Fact]
    public async Task A_long_body_is_cut_to_the_excerpt_and_a_binary_one_is_described_not_shown()
    {
        await using var api = await TargetApi.StartAsync();

        var text = await FindingFixture.FindAsync(api, Get("/long"), Identity.Anonymous, [Identity.Anonymous]);
        var binary = await FindingFixture.FindAsync(api, Get("/big"), Identity.Anonymous, [Identity.Anonymous]);

        Assert.Equal(ResponseExcerpt.MaxCharacters, text.Proof.ResponseExcerpt.Length);
        Assert.True(text.Proof.ResponseTruncated);
        Assert.Equal($"({HttpEngineOptions.MaxResponseBytes}+ bytes of binary content, not shown)", binary.Proof.ResponseExcerpt);
    }

    [Theory]
    [InlineData("HEAD", "curl -i --head ")]
    [InlineData("TRACE", "curl -i -X TRACE ")]
    [InlineData("GET", "curl -i http")]
    public async Task The_curl_command_names_the_method_the_way_curl_expects(string method, string start)
    {
        await using var api = await TargetApi.StartAsync();

        var finding = await FindingFixture.FindAsync(api, Get("/orders") with { Method = method }, Identity.Anonymous, [Identity.Anonymous]);

        Assert.StartsWith(start, finding.Proof.Curl, StringComparison.Ordinal);
    }

    [Fact]
    public void A_finding_needs_a_request_the_api_answered()
    {
        var exchange = new HttpExchange { Request = Get("/orders"), IdentityName = Identity.AnonymousName, Url = new Uri("http://localhost/orders"), Outcome = ExchangeOutcome.BudgetExhausted };
        var endpoint = new ApiEndpoint { Method = "GET", Path = "/orders", Parameters = [], Security = [] };

        var error = Assert.Throws<FeintlaneException>(() =>
            new FindingBuilder(new SecretMasker([Identity.Anonymous])).Create(FindingFixture.Attack, endpoint, exchange, Identity.Anonymous, "Nothing came back."));

        Assert.Equal(ErrorCodes.FindingWithoutAnswer, error.Error.Code);
    }

    private static ApiRequest Get(string path, params KeyValuePair<string, string>[] headers) => new("GET", path, headers, null, null);
}
