using Microsoft.AspNetCore.Mvc;
using System.Text.Json.Serialization;
using OpenWaf.Edge.Health;

namespace OpenWaf.Edge.Admin;

/// <summary>
/// The edge's source-generated JSON contract — the half of the NativeAOT slice
/// that is not the database.
///
/// Measured on 2026-10-06, the AOT edge did not start at all: the host died with
/// <c>JsonTypeInfo metadata for type 'OpenWaf.Edge.Admin.NewBlockRequest' was not
/// provided by TypeInfoResolver</c> (3 refusals in the probe window), while the
/// route handlers in that same stack are already the generated ones
/// (<c>GeneratedRouteBuilderExtensionsCore</c>). So the API half is not missing
/// code generation; it is missing a registered contract for the types that cross
/// the wire. A NativeAOT binary has no reflection resolver to fall back on, and
/// the fallback it would need is exactly the thing the runtime refuses
/// (<c>Dynamic code isn't supported with NativeAOT</c>).
///
/// What registering it bought, measured on 2026-10-07 with the same probe: the
/// edge now reaches <c>Now listening on:</c>, creates its 12 tables from the DDL
/// it carries and proxies a request to the upstream for 200. The one shape still
/// refused at run time was <c>/healthz</c> — 55 refusals, all of them the same
/// anonymous 8-property literal, now <see cref="HealthDto"/>. That is the shape
/// the container's own HEALTHCHECK asks, so the edge was serving traffic while
/// declaring itself dead.
///
/// The recipe is taken, not invented: this is how the neighbouring .NET 10
/// NativeAOT deployment does it (<c>app/lib/Kernel/KernelJson.cs</c> and
/// <c>api/Domain/AppJson.cs</c> in <c>~/work/tskr</c> — one context per assembly,
/// registered by one line in <c>Program.cs</c>).
///
/// <see cref="JsonSourceGenerationOptionsAttribute"/> is load-bearing, not
/// decoration: the generated contract carries the property names, so a context
/// without the camelCase policy would answer <c>{"Error": …}</c> where the console,
/// the smoke gate and every integration assertion read <c>{"error": …}</c>. The
/// options below are the ones minimal APIs use today (<c>JsonSerializerDefaults.Web</c>),
/// so registering this context changes no byte on a non-AOT build.
/// </summary>
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    PropertyNameCaseInsensitive = true,
    DefaultIgnoreCondition = JsonIgnoreCondition.Never)]
[JsonSerializable(typeof(ErrorDto))]
[JsonSerializable(typeof(ReadOnlyRefusalDto))]
[JsonSerializable(typeof(NewBlockRequest))]
[JsonSerializable(typeof(NewAllowRequest))]
[JsonSerializable(typeof(NewRuleRequest))]
[JsonSerializable(typeof(NewRateRuleRequest))]
[JsonSerializable(typeof(PolicyUpdateRequest))]
[JsonSerializable(typeof(BlockDto))]
[JsonSerializable(typeof(AllowDto))]
[JsonSerializable(typeof(RuleDto))]
[JsonSerializable(typeof(RateRuleDto))]
[JsonSerializable(typeof(PolicyDto))]
[JsonSerializable(typeof(NetblockDto))]
[JsonSerializable(typeof(RateSourceDto))]
[JsonSerializable(typeof(ObservationDto))]
[JsonSerializable(typeof(StreakDto))]
// The body Results.Problem writes — the error path of /readyz and of every
// handler that catches. Measured 2026-10-07: once /healthz got its contract this
// was the ONLY remaining refusal in the probe window (1 of them), and it turned a
// 503 that names the failure into a 500 that names nothing.
[JsonSerializable(typeof(ProblemDetails))]
[JsonSerializable(typeof(ValidationProblemDetails))]
[JsonSerializable(typeof(HealthDto))]
[JsonSerializable(typeof(ReadinessDto))]
[JsonSerializable(typeof(CountrySummaryDto))]
[JsonSerializable(typeof(HistoryEvent))]
[JsonSerializable(typeof(HorizonRow))]
[JsonSerializable(typeof(HorizonAfter))]
[JsonSerializable(typeof(SearchHit))]
[JsonSerializable(typeof(ImpactSource))]
[JsonSerializable(typeof(ImpactRow))]
[JsonSerializable(typeof(ConfigImportDocument))]
[JsonSerializable(typeof(RejectedItem))]
internal partial class EdgeJson : JsonSerializerContext;
