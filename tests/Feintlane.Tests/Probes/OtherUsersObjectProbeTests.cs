using Feintlane.Engine;
using Feintlane.Mapping;
using Feintlane.Probes;
using Feintlane.Tests.Samples;

namespace Feintlane.Tests.Probes;

public sealed class OtherUsersObjectProbeTests : IDisposable
{
    // The sample API's lists in front of the first id of an endpoint that reads one object; /articles is shared.
    private const int Lists = 16;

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

        // Tickets and claims open to support but not the other way round; letters and statements open to everyone.
        Assert.Equal(["GET /letters/{id}", "GET /statements/{id}"], Endpoints(findings));
    }

    [Fact]
    public async Task A_pair_that_proves_nothing_does_not_stop_the_next_pair_from_being_tried()
    {
        var (findings, _) = await ScanAsync(("alice", 1), ("support", 1), ("bob", 1));

        Assert.Contains("GET /claims/{id}", Endpoints(findings));
        Assert.DoesNotContain("GET /tickets/{id}", Endpoints(findings));
    }

    [Fact]
    public async Task A_field_is_left_out_only_after_the_owner_saw_it_change()
    {
        var (findings, _) = await ScanAsync(("alice", 1), ("bob", 1));

        var statements = Assert.Single(findings, finding => finding.Endpoint == "GET /statements/{id}");
        Assert.EndsWith("changed between two reads by the object's owner: /traceId.", statements.Evidence, StringComparison.Ordinal);
        Assert.DoesNotContain("Left out", findings.Single(finding => finding.Endpoint == "GET /letters/{id}").Evidence, StringComparison.Ordinal);

        // A changing field never hides data the user did not get, whose object an answer is about, or a refusal.
        Assert.DoesNotContain("GET /memos/{id}", Endpoints(findings));
        Assert.DoesNotContain("GET /dashboards/{id}", Endpoints(findings));
        Assert.DoesNotContain("GET /payslips/{id}", Endpoints(findings));
    }

    [Fact]
    public async Task An_endpoint_whose_answers_differ_only_in_the_id_asked_for_is_not_a_finding()
    {
        var (findings, _) = await ScanAsync(("alice", 1), ("bob", 1));

        // Letters repeat the id too, but also hold the owner's data.
        Assert.DoesNotContain("GET /stamps/{id}", Endpoints(findings));
        Assert.Contains("GET /letters/{id}", Endpoints(findings));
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

        Assert.Equal(["GET /claims/{id}", "GET /folders/{folderId}/files/{fileId}", "GET /letters/{id}", "GET /statements/{id}"], Endpoints(findings));
    }

    [Fact]
    public async Task The_finding_proves_the_read_as_the_user_the_object_is_not_listed_for()
    {
        var (findings, _) = await ScanAsync(("alice", 1), ("bob", 1));

        var finding = Assert.Single(findings, finding => finding.Endpoint == "GET /letters/{id}");
        Assert.Equal(ApiRisk.BrokenObjectLevelAuthorization, finding.Risk);
        Assert.Equal("user1", finding.Identity);
        Assert.Contains("/letters/101", finding.Proof.Curl, StringComparison.Ordinal);
        Assert.Contains("answered 401", finding.Evidence, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_nested_object_is_read_through_the_lists_of_its_parents()
    {
        var (findings, _) = await ScanAsync(("alice", 1), ("bob", 1));

        var files = Assert.Single(findings, finding => finding.Endpoint == "GET /folders/{folderId}/files/{fileId}");
        Assert.Contains("/folders/11/files/1101", files.Proof.Curl, StringComparison.Ordinal);
        Assert.StartsWith("GET /folders lists the parent of this object for 'user0' and not for 'user1'", files.Evidence, StringComparison.Ordinal);
        Assert.DoesNotContain("GET /folders/{folderId}/notes/{noteId}", Endpoints(findings));
        Assert.DoesNotContain("GET /folders/{folderId}/files/{fileId}/history", Endpoints(findings));

        // Answers that differ in nothing but the folder's id and the seal's.
        Assert.DoesNotContain("GET /folders/{folderId}/seals/{sealId}", Endpoints(findings));
    }

    [Fact]
    public async Task Objects_under_a_parent_both_users_share_are_nobodys_own()
    {
        var (findings, _) = await ScanAsync(("alice", 1), ("bob", 1));

        Assert.DoesNotContain("GET /teams/{teamId}/docs/{docId}", Endpoints(findings));
    }

    [Fact]
    public async Task An_endpoint_given_as_shared_is_left_out_and_reported_without_it()
    {
        var identities = IdentityParser.Parse(api.Auth(), api.OtherIdentities());

        var (withShared, _) = await SampleApiScan.RunAsync(api, [new OtherUsersObjectProbe()], identities);
        var (withoutShared, _) = await SampleApiScan.RunAsync(api, [new OtherUsersObjectProbe()], identities, shared: []);

        Assert.DoesNotContain("GET /articles/{id}", Endpoints(withShared));
        Assert.Contains("GET /articles/{id}", Endpoints(withoutShared));
        Assert.Equal(Endpoints(withShared), Endpoints(withoutShared.Where(finding => finding.Endpoint != "GET /articles/{id}")));
    }

    [Theory]
    [InlineData(3)]
    [InlineData(20)]
    [InlineData(31)]
    [InlineData(45)]
    public async Task The_budget_bounds_every_pair_and_every_second_read_and_a_comparison_cut_short_reports_nothing(int budget)
    {
        var identities = IdentityParser.Parse(api.Auth(), ["support=Bearer " + api.Token("support", TimeSpan.FromHours(1)), .. api.OtherIdentities()]);
        var holes = ExpectedFindings.Markers().Where(marker => marker.IsHole && marker.Attack == "FA101").Select(marker => marker.Endpoint).ToList();

        var (findings, sent) = await SampleApiScan.RunAsync(api, [new OtherUsersObjectProbe()], identities, budget);

        Assert.True(sent <= budget, $"{sent} requests sent on a budget of {budget}.");
        Assert.All(findings, finding => Assert.Contains(finding.Endpoint, holes));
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

    [Theory]
    [InlineData("/projects/{projectId}/issues/{issueId}", 3, "/projects,/projects/{id}/issues", "/projects/a%2Fb/issues/c")]
    [InlineData("/projects/{projectId}/issues/{issueId}/comments", 3, "/projects,/projects/{id}/issues", "/projects/a%2Fb/issues/c/comments")]
    [InlineData("/projects/{projectId}/issues/{issueId}", 1, null, null)]
    [InlineData("/projects/{projectId}/boards/{boardId}", 3, null, null)]
    [InlineData("/projects/{projectId}/issues/{issueId}/notes/{noteId}/edits/{editId}", 3, null, null)]
    public void A_nested_item_endpoint_has_a_list_for_each_id(string path, int maxLevels, string? lists, string? read)
    {
        var endpoints = new[] { "/projects", "/projects/{id}/issues", "/projects/{id}/issues/{issueId}/notes", "/projects/{a}/issues/{b}/notes/{c}/edits" }.Select(Get);
        var endpoint = Get(path);
        var map = new ApiMap { Title = "Projects", SpecificationVersion = "3.1", BasePath = "", Warnings = [], Endpoints = [.. endpoints, endpoint] };

        var item = ItemEndpoint.Of(map, endpoint, maxLevels);

        Assert.Equal(lists, item is null ? null : string.Join(',', item.Levels.Select(level => level.List.Path)));
        Assert.Equal(read, item?.Read("a/b", "c").PathAndQuery);
        if (item is not null)
            Assert.Equal("/projects/x/issues", item.ListRequest(1, ["x", "y"]).PathAndQuery);
    }

    public void Dispose() => api.Dispose();

    /// <summary>Scans as the given users, each with a token that expires in so many hours, named user0, user1 and so on.</summary>
    private Task<(IReadOnlyList<Finding> Findings, int RequestsSent)> ScanAsync(params (string Subject, int Hours)[] users) =>
        SampleApiScan.RunAsync(api, [new OtherUsersObjectProbe()], IdentityParser.Parse(
            null, [.. users.Select((user, index) => $"user{index}=Bearer {api.Token(user.Subject, TimeSpan.FromHours(user.Hours))}")]));

    private static List<string> Endpoints(IEnumerable<Finding> findings) =>
        [.. findings.Select(finding => finding.Endpoint).Order(StringComparer.Ordinal)];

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
