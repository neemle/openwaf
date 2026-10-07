using Microsoft.AspNetCore.Http.Metadata;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using OpenWaf.Edge.Admin;

namespace OpenWaf.Tests.Integration;

/// <summary>
/// The AOT half of the admin API, checked on the tree that still ships JIT.
///
/// Measured on 2026-10-06, the NativeAOT edge does not reach the query wall at
/// all: the host refuses to start with <c>JsonTypeInfo metadata for type
/// 'OpenWaf.Edge.Admin.NewBlockRequest' was not provided by TypeInfoResolver</c>
/// (3 refusals in the probe window, first type named). A JIT build never notices,
/// because it falls back to a reflection resolver that an AOT binary does not
/// have — so the failure is invisible here until it is a dead container there.
///
/// This test asks the running edge which body types its endpoints accept, and
/// demands a compiled contract for each one. It reads the answer from the live
/// endpoint table rather than from a list kept by hand, so an endpoint added
/// without a contract is red here and not in the weekly probe.
///
/// The count assertion is not decoration: a guard that walks an empty set passes,
/// and the empty set is exactly what a metadata change would produce. The number
/// below is the measured count of distinct request-body types this edge accepts.
/// </summary>
public sealed class AotJsonContractTests
{
    private const int ExpectedBodyTypeCount = 5;

    [Fact]
    public async Task Every_request_body_the_edge_accepts_has_a_compiled_json_contract()
    {
        await using var f = new EdgeFixture(threshold: 9);
        var source = f.Factory.Services.GetRequiredService<EndpointDataSource>();

        var bodies = new HashSet<Type>();
        foreach (var endpoint in source.Endpoints)
            foreach (var metadata in endpoint.Metadata)
                if (metadata is IAcceptsMetadata accepts && accepts.RequestType is { } body)
                    bodies.Add(body);

        // The set has to be non-empty and the right size, or the assertion below
        // is vacuous. 5: NewBlockRequest, NewAllowRequest, NewRuleRequest,
        // NewRateRuleRequest, PolicyUpdateRequest — measured, not assumed.
        Assert.Equal(ExpectedBodyTypeCount, bodies.Count);

        var missing = bodies
            .Where(t => EdgeJson.Default.GetTypeInfo(t) is null)
            .Select(t => t.FullName)
            .OrderBy(n => n, StringComparer.Ordinal)
            .ToList();

        Assert.True(missing.Count == 0,
            "these request bodies have no source-generated contract, so a NativeAOT edge "
            + "will not start on them: " + string.Join(", ", missing));
    }

    [Fact]
    public void The_problem_body_every_handler_falls_back_to_has_a_contract()
    {
        // Results.Problem is the error path of /readyz and of any handler that
        // catches. It writes ProblemDetails, which is nobody's DTO in this
        // project, so nothing else in the build asks for a contract for it — and
        // a NativeAOT binary has no resolver to discover one. Measured
        // 2026-10-07, after the /healthz shape came down: this was the single
        // remaining JsonTypeInfo refusal in the probe window, and its visible
        // effect was that a /readyz 503 explaining the failure became a 500
        // explaining nothing.
        Assert.NotNull(EdgeJson.Default.GetTypeInfo(typeof(Microsoft.AspNetCore.Mvc.ProblemDetails)));
        Assert.NotNull(EdgeJson.Default.GetTypeInfo(typeof(Microsoft.AspNetCore.Mvc.ValidationProblemDetails)));
    }

    [Fact]
    public void The_generated_contract_uses_the_wire_names_the_operator_reads()
    {
        // The camelCase generation option is load-bearing. Without it the same
        // record answers {"Error": …} and every consumer of this API — the
        // console, the smoke gate, the operator's scripts — reads a body with no
        // error in it. Asserted on the contract itself, so the regression is
        // caught without waiting for a page to go blank.
        var info = EdgeJson.Default.GetTypeInfo(typeof(ErrorDto));
        Assert.NotNull(info);

        var names = info!.Properties
            .Select(p => p.Name)
            .OrderBy(n => n, StringComparer.Ordinal)
            .ToList();
        Assert.Equal(new[] { "error" }, names);

        var refusal = EdgeJson.Default.GetTypeInfo(typeof(ReadOnlyRefusalDto));
        Assert.NotNull(refusal);
        Assert.Equal(
            new[] { "error", "tokenLevel" },
            refusal!.Properties.Select(p => p.Name)
                .OrderBy(n => n, StringComparer.Ordinal)
                .ToArray());
    }
}
