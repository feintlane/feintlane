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
    [InlineData("alice")]
    [InlineData("bob")]
    public async Task A_protected_endpoint_knows_whose_token_it_got(string user)
    {
        using var orders = JsonDocument.Parse(await (await Get("/orders", api.Token(user, Hour))).Content.ReadAsStringAsync());

        Assert.Equal(user, orders.RootElement.GetProperty("owner").GetString());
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
    [InlineData("/letters", true, true)]
    [InlineData("/parcels", false, false)]
    [InlineData("/recipes", true, true)]
    [InlineData("/wish-lists", true, true)]
    [InlineData("/badges", false, false)]
    [InlineData("/tickets", false, true)]
    public async Task Only_the_letters_open_to_a_user_whose_list_does_not_show_them(string list, bool opensToBob, bool opensToSupport)
    {
        const string AlicesItem = "\"id\":101,";
        var (alice, bob, support) = (api.Token("alice", Hour), api.Token("bob", Hour), api.Token("support", Hour));

        async Task<bool> Shows(string path, string? token) =>
            (await (await Get(path, token)).Content.ReadAsStringAsync()).Contains(AlicesItem, StringComparison.Ordinal);

        Assert.True(await Shows(list, alice));
        Assert.True(await Shows($"{list}/101", alice));
        Assert.Equal(opensToBob, await Shows($"{list}/101", bob));
        Assert.Equal(opensToSupport, await Shows($"{list}/101", support));

        // Opening another user's object is a hole unless the API shows it to everyone anyway, in the list or without a token.
        var shownToEveryone = await Shows(list, bob) || await Shows($"{list}/101", token: null);
        Assert.Equal(list == "/letters", opensToBob && !shownToEveryone);
    }

    [Fact]
    public async Task Customers_open_each_others_claims_but_not_the_support_teams()
    {
        var (alice, support) = (api.Token("alice", Hour), api.Token("support", Hour));

        Assert.Equal(HttpStatusCode.OK, (await Get("/claims/201", alice)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await Get("/claims/301", alice)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await Get("/claims/101", support)).StatusCode);
    }

    [Fact]
    public async Task A_stamp_says_the_same_to_every_user_and_holds_nothing_but_its_id()
    {
        var alices = await (await Get("/stamps/101", api.Token("alice", Hour))).Content.ReadAsStringAsync();
        var bobs = await (await Get("/stamps/101", api.Token("bob", Hour))).Content.ReadAsStringAsync();

        Assert.Equal("""{"id":"101","valid":true}""", alices);
        Assert.Equal(alices, bobs);
    }

    [Fact]
    public async Task A_statement_opens_to_any_user_and_no_two_answers_are_equal()
    {
        var (alice, bob) = (api.Token("alice", Hour), api.Token("bob", Hour));

        var first = await (await Get("/statements/101", alice)).Content.ReadAsStringAsync();
        var second = await (await Get("/statements/101", alice)).Content.ReadAsStringAsync();
        var bobs = await (await Get("/statements/101", bob)).Content.ReadAsStringAsync();

        Assert.NotEqual(first, second);
        Assert.Contains("Written by alice, to the bank.", bobs, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_file_opens_to_any_user_by_its_folder_and_its_id_though_the_folder_does_not()
    {
        var (alice, bob) = (api.Token("alice", Hour), api.Token("bob", Hour));

        Assert.Equal(HttpStatusCode.NotFound, (await Get("/folders/11/files", bob)).StatusCode);
        Assert.Contains("Alice's tax return.", await (await Get("/folders/11/files/1101", bob)).Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.NotFound, (await Get("/folders/11/notes/1102", bob)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await Get("/folders/11/notes/1102", alice)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await Get("/folders/11/files/1101/history", bob)).StatusCode);
        Assert.Equal("""{"folder":"11","id":"1103","valid":true}""", await (await Get("/folders/11/seals/1103", bob)).Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Team_documents_and_articles_open_to_every_user_who_may_read_them()
    {
        var (alice, bob) = (api.Token("alice", Hour), api.Token("bob", Hour));

        Assert.Equal(await (await Get("/teams", alice)).Content.ReadAsStringAsync(), await (await Get("/teams", bob)).Content.ReadAsStringAsync());
        Assert.DoesNotContain("2101", await (await Get("/teams/21/docs", bob)).Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.Contains("Alice's draft", await (await Get("/teams/21/docs/2101", bob)).Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.NotFound, (await Get("/teams/21/docs/2101", api.Token("support", Hour))).StatusCode);
        Assert.Contains("Written by alice", await (await Get("/articles/101", bob)).Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_memo_shows_its_text_only_to_its_owner()
    {
        var alices = await (await Get("/memos/101", api.Token("alice", Hour))).Content.ReadAsStringAsync();
        var bobs = await (await Get("/memos/101", api.Token("bob", Hour))).Content.ReadAsStringAsync();

        Assert.Contains("Written by alice, to the bank.", alices, StringComparison.Ordinal);
        Assert.DoesNotContain("Written by alice", bobs, StringComparison.Ordinal);
        Assert.Contains("(hidden)", bobs, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_payslip_is_only_its_owners_and_a_dashboard_always_the_callers()
    {
        var (alice, bob) = (api.Token("alice", Hour), api.Token("bob", Hour));

        Assert.Equal(HttpStatusCode.OK, (await Get("/payslips/101", alice)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await Get("/payslips/101", bob)).StatusCode);
        Assert.Contains("\"user\":\"bob\"", await (await Get("/dashboards/101", bob)).Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_survey_is_the_same_for_every_user_and_every_id()
    {
        var alices = await (await Get("/surveys/101", api.Token("alice", Hour))).Content.ReadAsStringAsync();
        var bobs = await (await Get("/surveys/201", api.Token("bob", Hour))).Content.ReadAsStringAsync();

        Assert.Contains("How did we do?", alices, StringComparison.Ordinal);
        Assert.Equal(alices, bobs);
    }

    [Theory]
    [InlineData("/admin/users", true)]
    [InlineData("/admin/invitations", false)]
    [InlineData("/admin/invitations/401", true)]
    [InlineData("/operations/usage", true)]
    [InlineData("/operations/audit-log", false)]
    public async Task Only_the_admin_endpoints_that_check_no_role_answer_an_ordinary_user(string path, bool open)
    {
        Assert.Equal(HttpStatusCode.Unauthorized, (await Get(path, token: null)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await Get(path, api.Token("admin", Hour))).StatusCode);
        Assert.Equal(open ? HttpStatusCode.OK : HttpStatusCode.Forbidden, (await Get(path, api.Token("alice", Hour))).StatusCode);
    }

    [Fact]
    public async Task The_other_admin_endpoints_give_an_ordinary_user_nothing_of_the_admins()
    {
        async Task<string> Body(string path, string? token) => await (await Get(path, token)).Content.ReadAsStringAsync();
        var (admin, alice) = (api.Token("admin", Hour), api.Token("alice", Hour));

        Assert.Contains("\"items\":[]", await Body("/admin/alerts", admin), StringComparison.Ordinal);
        Assert.Contains("admin", await Body("/admin/session", admin), StringComparison.Ordinal);
        Assert.DoesNotContain("admin", await Body("/admin/session", alice), StringComparison.Ordinal);
        Assert.Equal(await Body("/admin/sign-in-options", admin), await Body("/admin/sign-in-options", token: null));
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
