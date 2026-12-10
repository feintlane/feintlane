using System.Text;
using Feintlane.Probes;

namespace Feintlane.Tests.Probes;

public sealed class StackTracePatternTests
{
    [Theory]
    [InlineData(".NET", "System.FormatException: bad\n   at System.Number.ThrowFormatException(ReadOnlySpan`1 value)\n   at Shop.Reports.Show(String id) in /src/Reports.cs:line 12")]
    [InlineData(".NET", """{"detail":"System.FormatException: bad\n   at System.Number.Parse(String s)\n   at Shop.Reports.Show(String id)"}""")]
    [InlineData("Java", "java.lang.NumberFormatException\n\tat java.lang.Integer.parseInt(Integer.java:652)\n\tat com.example.Reports.show(Reports.java:42)")]
    [InlineData("Python", "Traceback (most recent call last):\n  File \"/app/main.py\", line 12, in show\nValueError: bad")]
    [InlineData("Node.js", "TypeError: bad\n    at show (/app/src/reports.js:12:5)\n    at Layer.handle (/app/node_modules/express/lib/router/layer.js:95:5)")]
    [InlineData("PHP", "Stack trace:\n#0 /var/www/src/Reports.php(42): App\\Reports->show()\n#1 /var/www/index.php(7): App\\Kernel->run()")]
    [InlineData("Ruby", "/app/controllers/reports_controller.rb:12:in `show'\n/app/lib/router.rb:40:in `call'")]
    public void A_stack_trace_is_recognised_by_its_frames(string platform, string body)
    {
        Assert.Equal(platform, StackTraceLeakProbe.Platform(Encoding.UTF8.GetBytes(body)));
    }

    [Theory]
    [InlineData("")]
    [InlineData("""{"title":"The id must be a number.","status":400}""")]
    [InlineData("We are open at Main Street (corner) and at Station Road (north side).")]
    [InlineData("System.FormatException: bad\n   at Shop.Reports.Show(String id)")]
    [InlineData("Traceback (most recent call last): see the log.")]
    public void Text_that_is_not_a_stack_trace_is_left_alone(string body)
    {
        Assert.Null(StackTraceLeakProbe.Platform(Encoding.UTF8.GetBytes(body)));
    }
}
