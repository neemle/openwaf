using System.Text.Json.Serialization;

namespace OpenWaf.Edge.Admin;

/// <summary>
/// The edge's source-generated JSON contract — the half of the NativeAOT slice
/// that is not the database.
///
/// Measured on 2026-10-06, the AOT edge does not start at all: the host dies with
/// <c>JsonTypeInfo metadata for type 'OpenWaf.Edge.Admin.NewBlockRequest' was not
/// provided by TypeInfoResolver</c> (3 refusals in the probe window), while the
/// route handlers in that same stack are already the generated ones
/// (<c>GeneratedRouteBuilderExtensionsCore</c>). So the API half is not missing
/// code generation; it is missing a registered contract for the types that cross
/// the wire. A NativeAOT binary has no reflection resolver to fall back on, and
/// the fallback it would need is exactly the thing the runtime refuses
/// (<c>Dynamic code isn't supported with NativeAOT</c>).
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
