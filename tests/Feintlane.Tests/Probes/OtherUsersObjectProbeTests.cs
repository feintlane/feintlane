using Feintlane.Engine;
using Feintlane.Mapping;
using Feintlane.Probes;
using Feintlane.Tests.Samples;

namespace Feintlane.Tests.Probes;

public sealed class OtherUsersObjectProbeTests : IDisposable
{
    // The sample API's list endpoints that have an endpoint to read one item.
    private const int Lists = 8;

    private readonly VulnApiHost api = new();

    [Fact]
    public async Task With_one_user_there_is_nobody_to_compare_with_and_nothing_is_sent()
    {
        var (findings, sent) = await ScanAsync(("alice", 1), ("alice", -1));

        Assert.Empty(findings);
        Assert.Equal(0, sent);
    }

    [Fact]
    public async Task Two_tokens_of_one_user_list_the_same_objects_and_no_object_is_asked_for()
    {
        var (findings, sent) = await ScanAsync(("alice", 1), ("alice", 2));

        Assert.Empty(findings);
        Assert.Equal(2 * Lists, sent);
    }

    [Theory]
    [InlineData("support", "alice")]
    [InlineData("alice", "support")]
    public async Task An_account_that_may_read_every_users_objects_is_not_a_finding(string first, string second)
    {
        var (findings, _) = await ScanAsync((first, 1), (second, 1));

        Assert.Equal("GET /letters/{id}", Assert.Single(findings).Endpoint);
    }

    [Fact]
    public async Task The_admin_is_not_used_as_the_other_user()
    {
        var identities = IdentityParser.Parse(api.Auth(), [], $"support=Bearer {api.Token("support", TimeSpan.FromHours(1))}");

        var (findings, sent) = await SampleApiScan.RunAsync(api, [new OtherUsersObjectProbe()], identities);

        Assert.Empty(findings);
        Assert.Equal(0, sent);
    }

    [Fact]
    public async Task The_second_user_is_found_behind_another_token_of_the_first()
    {
        var (findings, _) = await ScanAsync(("alice", 1), ("alice", 2), ("bob", 1));

        Assert.Equal("GET /letters/{id}", Assert.Single(findings).Endpoint);
    }

    [Fact]
    public async Task The_finding_proves_the_read_as_the_user_the_object_is_not_listed_for()
    {
        var (findings, _) = await ScanAsync(("alice", 1), ("bob", 1));

        var finding = Assert.Single(findings);
        Assert.Equal(ApiRisk.BrokenObjectLevelAuthorization, finding.Risk);
        Assert.Equal("user1", finding.Identity);
        Assert.Contains("/letters/101", finding.Proof.Curl, StringComparison.Ordinal);
        Assert.Contains("answered 401", finding.Evidence, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("""[{"id":7},{"id":8}]""", "id", "7,8")]
    [InlineData("""{"total":1,"tags":["x"],"items":[{"id":"a-1"}]}""", "id", "a-1")]
    [InlineData("""[{"id":1,"order_id":"n-5"}]""", "orderId", "n-5")]
    [InlineData("""[{"userId":3,"OrderID":4}]""", "order", "4")]
    [InlineData("""[{"userId":3,"id":4}]""", "orderId", "4")]
    [InlineData("""[{"userId":3},{"id":null},{"id":{}},{"id":""},{"id":".."},{"id":1.5},5]""", "id", "")]
    [InlineData("""{"mine":[{"id":1}],"others":[{"id":2}]}""", "id", "")]
    [InlineData("""{"id":1}""", "id", "")]
    [InlineData("""[{"id":1}""", "id", "")]
    [InlineData("", "id", "")]
    public void Ids_are_read_from_the_one_list_of_objects_in_the_answer(string body, string parameter, string expected) =>
        Assert.Equal(expected, string.Join(',', ListedIds.Read(Answer(body), parameter)));

    [Fact]
    public void A_list_that_was_cut_short_or_refused_gives_no_ids()
    {
        var answer = Answer("""[{"id":1}]""");

        Assert.Empty(ListedIds.Read(answer with { ResponseTruncated = true }, "id"));
        Assert.Empty(ListedIds.Read(answer with { StatusCode = 403 }, "id"));
    }

    [Theory]
    [InlineData("/orders/{id}", "/orders")]
    [InlineData("/orders/{id}/invoice", "/orders")]
    [InlineData("/v1/orders/{id}", null)]
    [InlineData("/orders/{id}.pdf", null)]
    [InlineData("/orders/no-{id}", null)]
    [InlineData("/{id}", null)]
    [InlineData("/orders", null)]
    [InlineData("/users/{userId}/orders/{id}", null)]
    public void An_item_endpoint_is_matched_with_the_list_in_front_of_its_id(string path, string? list)
    {
        var parameters = path.Split('{').Skip(1).Select(part => new ApiParameter(part.Split('}')[0], ApiParameterLocation.Path, Required: true, ApiSchema.Unknown, Example: null));
        var endpoint = Get(path) with { Parameters = [.. parameters] };
        var map = new ApiMap { Title = "Orders", SpecificationVersion = "3.1", BasePath = "", Warnings = [], Endpoints = [Get("/orders"), Get("/users/{userId}/orders"), endpoint] };

        var item = ItemEndpoint.Of(map, endpoint);

        Assert.Equal(list, item?.List.Path);
        if (item is not null)
            Assert.Equal(path.Replace("{id}", "a%2Fb", StringComparison.Ordinal), item.Read("a/b").PathAndQuery);
    }

    public void Dispose() => api.Dispose();

    /// <summary>Scans as the given users, each with a token that expires in so many hours, named user0, user1 and so on.</summary>
    private Task<(IReadOnlyList<Finding> Findings, int RequestsSent)> ScanAsync(params (string Subject, int Hours)[] users) =>
        SampleApiScan.RunAsync(api, [new OtherUsersObjectProbe()], IdentityParser.Parse(
            null, [.. users.Select((user, index) => $"user{index}=Bearer {api.Token(user.Subject, TimeSpan.FromHours(user.Hours))}")]));

    private static ApiEndpoint Get(string path) => new() { Method = "GET", Path = path, Parameters = [], Security = [] };

    private static HttpExchange Answer(string body) => new()
    {
        Request = SampleRequestBuilder.For(Get("/orders")),
        IdentityName = "alice",
        Url = new Uri("http://localhost/orders"),
        Outcome = ExchangeOutcome.Completed,
        StatusCode = 200,
        ResponseBody = System.Text.Encoding.UTF8.GetBytes(body)
    };
}
