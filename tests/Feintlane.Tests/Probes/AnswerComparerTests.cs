using System.Text;
using Feintlane.Engine;
using Feintlane.Mapping;
using Feintlane.Probes;

namespace Feintlane.Tests.Probes;

public sealed class AnswerComparerTests
{
    [Theory]
    [InlineData("""{"id":1,"traceId":"a"}""", """{"id":1,"traceId":"b"}""", "/traceId")]
    [InlineData("""{"id":1,"meta":{"at":1,"by":"x"}}""", """{"id":1,"meta":{"at":2,"by":"x"}}""", "/meta/at")]
    [InlineData("""[{"a/b~":1},{"a/b~":1}]""", """[{"a/b~":1},{"a/b~":2}]""", "/1/a~1b~0")]
    [InlineData("""{"seen":null}""", """{"seen":"today"}""", "/seen")]
    [InlineData("""{"id":1}""", """{"id":1}""", "")]
    public void Only_the_fields_whose_values_differ_are_changed(string first, string second, string expected) =>
        Assert.Equal(expected, string.Join(',', AnswerComparer.ChangedFields(Answer(first), Answer(second))!.Order(StringComparer.Ordinal)));

    [Theory]
    [InlineData("""{"id":1,"items":[1]}""", """{"id":1,"items":[1,2]}""")]
    [InlineData("""{"id":1}""", """{"id":1,"extra":true}""")]
    [InlineData("""{"id":1,"name":"a"}""", """{"name":"a","id":1}""")]
    [InlineData("""{"meta":{"at":1}}""", """{"meta":"at 1"}""")]
    [InlineData("not json", "not json either")]
    public void Answers_of_another_shape_cannot_be_compared_field_by_field(string first, string second) =>
        Assert.Null(AnswerComparer.ChangedFields(Answer(first), Answer(second)));

    [Fact]
    public void Answers_that_are_not_both_whole_with_one_status_cannot_be_compared()
    {
        var answer = Answer("""{"id":1}""");

        Assert.Null(AnswerComparer.ChangedFields(answer, answer with { StatusCode = 201 }));
        Assert.Null(AnswerComparer.ChangedFields(answer, answer with { ResponseTruncated = true }));
        Assert.False(AnswerComparer.Same(answer, answer with { StatusCode = 404 }));
    }

    [Theory]
    [InlineData("""{"id":1,"text":"x","traceId":"a"}""", """{"id":1,"text":"x","traceId":"b"}""", true)]
    [InlineData("""{"id":1,"text":"x","traceId":"a"}""", """{"id":1,"text":"y","traceId":"b"}""", false)]
    [InlineData("""{"id":1,"text":"x","traceId":"a"}""", """{"id":1,"text":"x","traceId":"a","more":1}""", false)]
    public void Only_the_fields_given_are_left_out(string left, string right, bool same) =>
        Assert.Equal(same, AnswerComparer.Same(Answer(left), Answer(right), new HashSet<string> { "/traceId" }));

    [Fact]
    public void Without_fields_to_leave_out_answers_are_compared_byte_for_byte()
    {
        Assert.True(AnswerComparer.Same(Answer("""{"id":1}"""), Answer("""{"id":1}""")));
        Assert.False(AnswerComparer.Same(Answer("""{"id":1}"""), Answer("""{ "id":1}""")));
    }

    [Theory]
    [InlineData("""{"id":101,"valid":true}""", """{"id":201,"valid":true}""", true)]
    [InlineData("""{"id":"101","valid":true}""", """{"id":"201","valid":true}""", true)]
    [InlineData("""{"id":101,"owner":"alice"}""", """{"id":201,"owner":"bob"}""", false)]
    [InlineData("""{"id":101,"of":201}""", """{"id":201,"of":201}""", true)]
    [InlineData("""{"id":101,"of":201}""", """{"id":201,"of":101}""", false)]
    [InlineData("stamp 101 is valid", "stamp 201 is valid", true)]
    [InlineData("letter 101 to the bank", "letter 201 to the landlord", false)]
    public void Answers_that_differ_only_in_the_id_asked_for_are_the_same(string left, string right, bool same) =>
        Assert.Equal(same, AnswerComparer.Same(Answer(left), Answer(right), leftIds: ["101"], rightIds: ["201"]));

    [Theory]
    [InlineData("""{"folder":11,"id":1101,"text":"x"}""", """{"folder":12,"id":1201,"text":"x"}""", true)]
    [InlineData("""{"folder":11,"id":1101,"text":"x"}""", """{"folder":12,"id":1201,"text":"y"}""", false)]
    [InlineData("""{"folder":11,"id":1101}""", """{"folder":1201,"id":12}""", false)]
    [InlineData("file 1101 in 11", "file 1201 in 12", true)]
    public void Answers_that_differ_only_in_every_id_of_a_nested_path_are_the_same(string left, string right, bool same) =>
        Assert.Equal(same, AnswerComparer.Same(Answer(left), Answer(right), leftIds: ["11", "1101"], rightIds: ["12", "1201"]));

    private static HttpExchange Answer(string body) => new()
    {
        Request = SampleRequestBuilder.For(new ApiEndpoint { Method = "GET", Path = "/orders/1", Parameters = [], Security = [] }),
        IdentityName = "alice",
        Url = new Uri("http://localhost/orders/1"),
        Outcome = ExchangeOutcome.Completed,
        StatusCode = 200,
        ResponseBody = Encoding.UTF8.GetBytes(body)
    };
}
