using Microsoft.AspNetCore.OpenApi;
using Microsoft.OpenApi;

namespace VulnApi;

/// <summary>Marks each operation with <see cref="BearerTokenRequired"/> as needing a bearer token.</summary>
internal sealed class BearerRequirementTransformer : IOpenApiOperationTransformer
{
    public Task TransformAsync(OpenApiOperation operation, OpenApiOperationTransformerContext context, CancellationToken cancellationToken)
    {
        if (context.Description.ActionDescriptor.EndpointMetadata.OfType<BearerTokenRequired>().Any())
        {
            operation.Security ??= [];
            operation.Security.Add(new OpenApiSecurityRequirement
            {
                [new OpenApiSecuritySchemeReference(BearerSchemeTransformer.SchemeName, context.Document)] = []
            });
        }

        return Task.CompletedTask;
    }
}
