using System.Text.Json;
using System.Text.Json.Nodes;
using Feintlane.Mapping;

namespace Feintlane.Tests.Mapping;

public sealed class SampleRequestTests
{
    [Theory]
    [InlineData(PublicDocuments.Swagger2, "GET /pets/{id}", "/pets/1")]
    [InlineData(PublicDocuments.Swagger2, "GET /pets", "/pets")]
    [InlineData(PublicDocuments.OpenApi30, "POST /{dataset}/{version}/records", "/oa_citations/v1/records")]
    [InlineData(PublicDocuments.OpenApi31, "GET /board/{row}/{column}", "/board/1/1")]
    public async Task Path_and_query_hold_a_valid_value_for_every_required_parameter(string document, string endpoint, string expected)
    {
        var request = await SampleAsync(document, endpoint);

        Assert.Equal(expected, request.PathAndQuery);
    }

    [Fact]
    public async Task A_malformed_sample_puts_the_given_value_in_every_parameter()
    {
        var map = await PublicDocuments.ReadAsync(PublicDocuments.OpenApi31);

        var request = SampleRequestBuilder.For(map.Endpoints.Single(candidate => candidate.ToString() == "GET /board/{row}/{column}"), "x!");

        Assert.Equal("/board/x%21/x%21", request.PathAndQuery);
    }

    [Fact]
    public async Task A_json_body_holds_every_property_the_client_may_send()
    {
        var request = await SampleAsync(PublicDocuments.Swagger2, "POST /pets");

        Assert.Equal("application/json", request.MediaType);
        Assert.Equal("""{"name":"sample","tag":"sample"}""", request.Body);
    }

    [Fact]
    public async Task A_form_body_is_written_from_the_defaults_the_document_gives()
    {
        var request = await SampleAsync(PublicDocuments.OpenApi30, "POST /{dataset}/{version}/records");

        Assert.Equal("application/x-www-form-urlencoded", request.MediaType);
        Assert.Equal("criteria=%2A%3A%2A&start=0&rows=100", request.Body);
    }

    [Fact]
    public async Task A_body_uses_the_example_the_document_gives()
    {
        var request = await SampleAsync(PublicDocuments.OpenApi31, "PUT /board/{row}/{column}");

        Assert.Equal("\".\"", request.Body);
    }

    [Theory]
    [InlineData(null, false, null, false, 1)]
    [InlineData(5, false, null, false, 5)]
    [InlineData(5, true, null, false, 6)]
    [InlineData(null, false, 0, false, 0)]
    [InlineData(null, false, 0, true, -1)]
    [InlineData(1, false, 3, false, 1)]
    public void An_integer_sample_stays_within_its_bounds(int? minimum, bool exclusiveMinimum, int? maximum, bool exclusiveMaximum, long expected)
    {
        var schema = new ApiSchema
        {
            Type = SchemaType.Integer,
            Minimum = minimum,
            ExclusiveMinimum = exclusiveMinimum,
            Maximum = maximum,
            ExclusiveMaximum = exclusiveMaximum
        };

        Assert.Equal(expected, SampleValues.For(schema)!.GetValue<long>());
    }

    [Theory]
    [InlineData("uuid", null, null, "00000000-0000-4000-8000-000000000001")]
    [InlineData("email", null, null, "user@example.com")]
    [InlineData("date-time", null, null, "2026-01-01T00:00:00Z")]
    [InlineData(null, 10, null, "sampleaaaa")]
    [InlineData(null, null, 3, "sam")]
    public void A_string_sample_follows_its_format_and_length(string? format, int? minLength, int? maxLength, string expected)
    {
        var schema = new ApiSchema { Type = SchemaType.String, Format = format, MinLength = minLength, MaxLength = maxLength };

        Assert.Equal(expected, SampleValues.For(schema)!.GetValue<string>());
    }

    [Fact]
    public void A_property_the_server_sets_is_left_out_of_a_sample_body()
    {
        var schema = new ApiSchema
        {
            Type = SchemaType.Object,
            Properties = new Dictionary<string, ApiSchema>
            {
                ["id"] = new() { Type = SchemaType.Integer, ReadOnly = true },
                ["name"] = new() { Type = SchemaType.String }
            }
        };

        Assert.Equal("""{"name":"sample"}""", SampleValues.For(schema)!.ToJsonString());
    }

    [Fact]
    public async Task A_schema_that_refers_to_itself_is_read_and_its_sample_stays_small()
    {
        const string document = """
            {
              "openapi": "3.0.3",
              "info": { "title": "Tree", "version": "1" },
              "paths": {
                "/nodes": {
                  "post": {
                    "requestBody": { "required": true, "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Node" } } } },
                    "responses": { "201": { "description": "Created" } }
                  }
                }
              },
              "components": {
                "schemas": {
                  "Node": {
                    "type": "object",
                    "required": ["name"],
                    "properties": {
                      "name": { "type": "string" },
                      "parent": { "$ref": "#/components/schemas/Node" },
                      "children": { "type": "array", "items": { "$ref": "#/components/schemas/Node" } }
                    }
                  }
                }
              }
            }
            """;
        using var stream = new MemoryStream(System.Text.Encoding.UTF8.GetBytes(document));

        var result = await ApiDocumentReader.ReadAsync(stream, "tree.json", CancellationToken.None);

        Assert.True(result.Succeeded);
        var body = SampleRequestBuilder.For(Assert.Single(result.Map.Endpoints)).Body;
        Assert.NotNull(body);
        Assert.True(body.Length < 200, body);
        Assert.Equal("sample", JsonNode.Parse(body)!["name"]!.GetValue<string>());
    }

    private static async Task<ApiRequest> SampleAsync(string document, string endpoint)
    {
        var map = await PublicDocuments.ReadAsync(document);
        return SampleRequestBuilder.For(map.Endpoints.Single(candidate => candidate.ToString() == endpoint));
    }
}
