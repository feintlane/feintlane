using Feintlane.Mapping;
using Feintlane.Tests.Samples;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Time.Testing;

namespace Feintlane.Tests.Mapping;

public sealed class ApiDocumentLoaderTests(VulnApiHost api) : IClassFixture<VulnApiHost>, IDisposable
{
    private readonly string folder = Directory.CreateTempSubdirectory("feintlane-tests-").FullName;

    [Fact]
    public async Task The_sample_apis_document_is_read_from_its_url_with_every_endpoint_and_the_security_it_declares()
    {
        using var http = new HttpMessageInvoker(api.CreateHandler());

        var result = await new ApiDocumentLoader(http).LoadAsync("http://localhost/openapi/v1.json", CancellationToken.None);

        Assert.True(result.Succeeded, string.Join(Environment.NewLine, result.Errors));
        var documented = api.Endpoints().Where(endpoint => !endpoint.StartsWith("TRACE ", StringComparison.Ordinal) && !endpoint.Contains("/openapi/", StringComparison.Ordinal));
        Assert.Equal(documented.Order(), result.Map.Endpoints.Select(endpoint => endpoint.ToString()).Order());

        var protectedPaths = result.Map.Endpoints.Where(endpoint => endpoint.RequiresCredentials).Select(endpoint => endpoint.Path).Order(StringComparer.Ordinal);
        Assert.Equal(
            [
                "/addresses", "/admin/alerts", "/admin/invitations", "/admin/invitations/{id}", "/admin/session", "/admin/users", "/articles", "/articles/{id}", "/badges", "/badges/{id}", "/claims", "/claims/{id}", "/dashboards", "/dashboards/{id}", "/feedback", "/folders", "/folders/{folderId}/drafts", "/folders/{folderId}/drafts/{draftId}", "/folders/{folderId}/files", "/folders/{folderId}/files/{fileId}", "/folders/{folderId}/files/{fileId}/history", "/folders/{folderId}/notes", "/folders/{folderId}/notes/{noteId}", "/folders/{folderId}/seals", "/folders/{folderId}/seals/{sealId}", "/invoices", "/letters", "/letters/{id}", "/memos", "/memos/{id}", "/operations/audit-log", "/operations/usage", "/orders", "/parcels", "/parcels/{id}",
                "/payment-methods", "/payslips", "/payslips/{id}", "/profile", "/recipes", "/recipes/{id}", "/stamps", "/stamps/{id}", "/statements", "/statements/{id}", "/surveys", "/surveys/{id}", "/teams", "/teams/{teamId}/docs", "/teams/{teamId}/docs/{docId}", "/tickets", "/tickets/{id}", "/vouchers", "/vouchers/{id}", "/wish-lists"
            ],
            protectedPaths);
        Assert.All(
            result.Map.Endpoints.Where(endpoint => endpoint.RequiresCredentials).SelectMany(endpoint => endpoint.Security).SelectMany(requirement => requirement.Schemes),
            scheme => Assert.Equal(SecuritySchemeKind.Bearer, scheme.Kind));
    }

    [Theory]
    [InlineData(PublicDocuments.Swagger2, "2.0")]
    [InlineData(PublicDocuments.OpenApi30, "3.0")]
    [InlineData(PublicDocuments.OpenApi31, "3.1")]
    public async Task A_public_document_is_read_with_every_operation_and_every_parameter(string name, string version)
    {
        var expected = PublicDocuments.Operations(name);

        var map = await PublicDocuments.ReadAsync(name);

        Assert.Equal(version, map.SpecificationVersion);
        Assert.Equal(expected.Keys.Order(), map.Endpoints.Select(endpoint => endpoint.ToString()).Order());
        Assert.All(map.Endpoints, endpoint => Assert.Equal(expected[endpoint.ToString()], endpoint.Parameters.Count));
        Assert.Empty(map.Warnings);
    }

    [Fact]
    public async Task A_swagger_2_document_gives_its_base_path_and_its_body_parameter_as_a_json_body()
    {
        var map = await PublicDocuments.ReadAsync(PublicDocuments.Swagger2);
        var create = map.Endpoints.Single(endpoint => endpoint.ToString() == "POST /pets");

        Assert.Equal("/api", map.BasePath);
        Assert.NotNull(create.Body);
        Assert.Equal("application/json", create.Body.MediaType);
        Assert.Equal(SchemaType.Object, create.Body.Schema.Type);
        Assert.Equal(["name", "tag"], create.Body.Schema.Properties.Keys.Order());
        Assert.Contains("name", create.Body.Schema.Required);
    }

    [Fact]
    public async Task Server_variables_take_their_defaults_in_the_base_path()
    {
        var map = await PublicDocuments.ReadAsync(PublicDocuments.OpenApi30);

        Assert.Equal("/ds-api", map.BasePath);
    }

    [Fact]
    public async Task Each_way_to_be_let_in_is_kept_apart()
    {
        var map = await PublicDocuments.ReadAsync(PublicDocuments.OpenApi31);
        var board = map.Endpoints.Single(endpoint => endpoint.ToString() == "GET /board");

        Assert.True(board.RequiresCredentials);
        Assert.Collection(board.Security,
            requirement => Assert.Equal(new ApiSecurityScheme("defaultApiKey", SecuritySchemeKind.ApiKey, "api-key", ApiParameterLocation.Header), Assert.Single(requirement.Schemes)),
            requirement => Assert.Equal(SecuritySchemeKind.OAuth2, Assert.Single(requirement.Schemes).Kind));
    }

    [Fact]
    public async Task A_missing_file_is_reported_with_its_path()
    {
        var path = Path.Combine(folder, "missing.json");

        var error = await FailureAsync(path);

        Assert.Equal(ErrorCodes.DocumentFileNotFound, error.Code);
        Assert.Contains(path, error.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("openapi: 3.0.3\ninfo:\n  title: YAML\n", ErrorCodes.DocumentNotJson)]
    [InlineData("""{ "hello": "world" }""", ErrorCodes.DocumentUnreadable)]
    [InlineData("""{ "openapi": "4.0.0", "info": { "title": "t", "version": "1" }, "paths": {} }""", ErrorCodes.DocumentVersionUnsupported)]
    [InlineData("""{ "openapi": "3.0.3", "info": { "title": "t", "version": "1" }, "paths": {} }""", ErrorCodes.DocumentHasNoOperations)]
    public async Task A_document_that_cannot_be_scanned_is_a_failed_result_with_its_code(string content, string code)
    {
        var path = Path.Combine(folder, "document.json");
        await File.WriteAllTextAsync(path, content);

        Assert.Equal(code, (await FailureAsync(path)).Code);
    }

    [Fact]
    public async Task A_file_larger_than_the_limit_is_not_read()
    {
        var path = Path.Combine(folder, "large.json");
        await using (var file = File.Create(path))
            file.SetLength(ApiDocumentLoader.MaxDocumentBytes + 1);

        Assert.Equal(ErrorCodes.DocumentTooLarge, (await FailureAsync(path)).Code);
    }

    [Fact]
    public async Task A_url_that_answers_with_an_error_is_reported_without_its_query()
    {
        var secret = Guid.NewGuid().ToString("N");
        using var http = new HttpMessageInvoker(api.CreateHandler());

        var result = await new ApiDocumentLoader(http).LoadAsync($"http://localhost/missing.json?api_key={secret}", CancellationToken.None);

        var error = Assert.Single(result.Errors);
        Assert.Equal(ErrorCodes.DocumentDownloadFailed, error.Code);
        Assert.Contains("404", error.Message, StringComparison.Ordinal);
        Assert.Contains("http://localhost/missing.json", error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(secret, error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_document_that_does_not_arrive_in_time_is_reported()
    {
        var started = new TaskCompletionSource();
        await using var server = await DocumentServer.StartAsync(app => app.MapGet("/openapi.json", async (HttpContext context) =>
        {
            started.TrySetResult();
            await Task.Delay(Timeout.Infinite, context.RequestAborted);
        }));
        using var http = server.CreateInvoker();
        var time = new FakeTimeProvider();

        var loading = new ApiDocumentLoader(http, time).LoadAsync("http://localhost/openapi.json", CancellationToken.None);
        await started.Task.WaitAsync(TimeSpan.FromSeconds(10));
        time.Advance(ApiDocumentLoader.DownloadTimeout);

        var error = Assert.Single((await loading.WaitAsync(TimeSpan.FromSeconds(10))).Errors);
        Assert.Equal(ErrorCodes.DocumentDownloadTimedOut, error.Code);
        Assert.Contains("http://localhost/openapi.json", error.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(PublicDocuments.Swagger2)]
    [InlineData(PublicDocuments.OpenApi30)]
    [InlineData(PublicDocuments.OpenApi31)]
    public async Task Every_path_of_a_document_is_found_on_its_line(string name)
    {
        var lines = await File.ReadAllLinesAsync(PublicDocuments.Path(name));

        var map = await PublicDocuments.ReadAsync(name);

        var paths = map.Endpoints.Select(endpoint => endpoint.Path).Distinct().ToList();
        Assert.Equal(paths.Order(StringComparer.Ordinal), map.PathLines.Keys.Order(StringComparer.Ordinal));
        Assert.All(paths, path => Assert.Contains($"\"{path}\"", lines[map.PathLines[path] - 1], StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_redirect_is_reported_and_not_followed()
    {
        var secret = Guid.NewGuid().ToString("N");
        var followed = false;
        await using var server = await DocumentServer.StartAsync(app =>
        {
            app.MapGet("/openapi.json", () => Results.Redirect($"http://localhost/moved/openapi.json?key={secret}"));
            app.MapGet("/moved/openapi.json", () => followed = true);
        });
        using var http = server.CreateInvoker();

        var result = await new ApiDocumentLoader(http).LoadAsync("http://localhost/openapi.json", CancellationToken.None);

        var error = Assert.Single(result.Errors);
        Assert.Equal(ErrorCodes.DocumentRedirected, error.Code);
        Assert.Contains("http://localhost/moved/openapi.json", error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(secret, error.Message, StringComparison.Ordinal);
        Assert.False(followed);
    }

    [Fact]
    public async Task A_download_that_does_not_say_its_length_stops_at_the_limit()
    {
        await using var server = await DocumentServer.StartAsync(app => app.MapGet("/openapi.json", async (HttpResponse response) =>
        {
            var chunk = new byte[64 * 1024];
            // Sequential: writing one response stream.
            for (var written = 0; written <= ApiDocumentLoader.MaxDocumentBytes; written += chunk.Length)
                await response.Body.WriteAsync(chunk);
        }));
        using var http = server.CreateInvoker();

        var result = await new ApiDocumentLoader(http).LoadAsync("http://localhost/openapi.json", CancellationToken.None);

        Assert.Equal(ErrorCodes.DocumentTooLarge, Assert.Single(result.Errors).Code);
    }

    public void Dispose() => Directory.Delete(folder, recursive: true);

    private async Task<FeintlaneError> FailureAsync(string path)
    {
        using var http = new HttpMessageInvoker(api.CreateHandler());
        var result = await new ApiDocumentLoader(http).LoadAsync(path, CancellationToken.None);

        Assert.False(result.Succeeded);
        Assert.Null(result.Map);
        return Assert.Single(result.Errors);
    }
}
