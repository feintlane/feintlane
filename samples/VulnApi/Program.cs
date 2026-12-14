using VulnApi;

var builder = WebApplication.CreateBuilder(args);

// A deliberately vulnerable API answers only on this machine, whatever --urls or ASPNETCORE_URLS say. The Server header
// is off so that no response gives away more than the holes marked in the code.
var port = builder.Configuration.GetValue("Port", 5080);
builder.WebHost.ConfigureKestrel(kestrel =>
{
    kestrel.ListenLocalhost(port);
    kestrel.AddServerHeader = false;
});

builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton<BearerTokens>();
builder.Services.AddProblemDetails();
builder.Services.AddCors(options =>
{
    options.AddPolicy(CorsPolicies.AnyOrigin, policy => policy
        .SetIsOriginAllowed(_ => true).AllowCredentials().AllowAnyHeader().AllowAnyMethod());
    options.AddPolicy(CorsPolicies.AllowList, policy => policy
        .WithOrigins(CorsPolicies.TrustedOrigin).AllowCredentials().AllowAnyHeader().AllowAnyMethod());
});
builder.Services.AddOpenApi(options =>
{
    options.AddDocumentTransformer<BearerSchemeTransformer>();
    options.AddOperationTransformer<BearerRequirementTransformer>();
});

var app = builder.Build();

app.UseMiddleware<SecurityHeadersMiddleware>();
app.UseCors();

app.MapOpenApi();
app.MapAuthorizationEndpoints();
app.MapNestedEndpoints();
app.MapAdminEndpoints();
app.MapAuthenticationEndpoints();
app.MapMisconfigurationEndpoints();
app.MapWriteEndpoints();

app.Lifetime.ApplicationStarted.Register(() => SampleTokens.Announce(app, port));

app.Run();
