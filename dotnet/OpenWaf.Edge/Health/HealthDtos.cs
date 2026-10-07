namespace OpenWaf.Edge.Health;

/// <summary>
/// What <c>/healthz</c> says. A named record rather than an anonymous literal for
/// one measured reason: this was the last response shape on the edge that had no
/// compiled JSON contract, and it is the shape the container's own HEALTHCHECK
/// asks. Measured 2026-10-07 on the NativeAOT binary — the host started, listened
/// and proxied traffic, and then answered 500 on every single <c>/healthz</c>
/// with <c>JsonTypeInfo metadata for type '&lt;&gt;f__AnonymousType52`8[…]' was not
/// provided by TypeInfoResolver</c>: 55 refusals in one probe window, all of them
/// this one shape. So the AOT edge was alive and its liveness probe was the thing
/// that could not read it — which in a scratch container means an edge that serves
/// traffic and is restarted anyway.
///
/// The property names are the wire contract the console, the smoke gate and the
/// readiness assertions already read; <c>EdgeJson</c>'s camelCase policy turns
/// these into exactly the JSON the anonymous literal produced, so this changes no
/// byte on any build.
/// </summary>
internal sealed record HealthDto(
    string Status,
    string Mode,
    double SnapshotAgeSeconds,
    double SnapshotTtlSeconds,
    bool GeoLoaded,
    string? GeoDatabase,
    DateTimeOffset? GeoBuiltAt,
    bool GeoStale);

/// <summary>What <c>/readyz</c> says when it has nothing to complain about. Named
/// for the same reason as <see cref="HealthDto"/>: a shape with no compiled
/// contract is a shape a NativeAOT build cannot serialise, and this one sits on
/// the endpoint an orchestrator uses to decide whether the edge stays in
/// rotation.</summary>
internal sealed record ReadinessDto(string Status);
