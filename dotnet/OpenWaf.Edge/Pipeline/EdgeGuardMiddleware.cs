using OpenWaf.Domain.Engine;
using OpenWaf.Domain.Policy;
using OpenWaf.Infrastructure.Geo;
using OpenWaf.Infrastructure.Persistence;

namespace OpenWaf.Edge.Pipeline;

/// <summary>
/// The only place in the pipeline that may refuse a request. Everything else
/// observes; this decides. That is the point of the design (OPEN-2): the
/// reference repo runs three guards that each short-circuit on their own, which
/// makes precedence a function of registration order. Here the order is fixed
/// in <see cref="DecisionEngine"/> and the answer is one value.
///
/// It reads an in-memory snapshot and never touches the database, so the cost
/// on the request path is a dictionary lookup plus, when the geo pillar is on,
/// one memory-mapped MMDB read.
/// </summary>
public sealed class EdgeGuardMiddleware(
    RequestDelegate next,
    EdgeStateStore state,
    IGeoIpLookup geo,
    RuleMatchLedger ledger,
    AlertWriter alerts,
    ILogger<EdgeGuardMiddleware> log)
{
    /// <summary>An observe-action rule matched and the request is going
    /// through. Count it, and alert at most once per rule per interval — the
    /// same storm rule the 5xx alerts learned.</summary>
    private async Task ObserveRuleMatchAsync(EdgeDecision decision, string path, CancellationToken ct)
    {
        if (decision.Reason is not { Length: > 5 } reason) return;
        if (!long.TryParse(reason[5..], out var ruleId)) return;

        var report = ledger.RecordAndReport(ruleId, DateTimeOffset.UtcNow);
        if (report is not (var matches, var since)) return;

        await alerts.RaiseAsync(
            "rule_match", decision.SourceKey ?? "unknown", matches, null, path,
            $"an observe rule matched {matches} {(matches == 1 ? "time" : "times")} " +
            $"since {since:O}: {decision.RulePattern} (action=observe, nothing was blocked)", ct);
    }

    public async Task InvokeAsync(HttpContext ctx)
    {
        var snapshot = state.GetOrRefresh();
        var path = ctx.Request.Path.Value ?? "/";
        var now = DateTimeOffset.UtcNow;

        var ip = ClientIp.Resolve(ctx, snapshot.Policy.TrustProxyHeaders);
        var country = snapshot.Policy.Geo == GeoMode.Off
            ? null
            : ClientIp.HeaderCountry(ctx) ?? geo.Lookup(ip);

        var decision = DecisionEngine.Decide(snapshot, ip, path, now, country);

        if (!decision.IsBlocked)
        {
            if (decision.Verdict == EdgeVerdict.PassRuleObserved)
                await ObserveRuleMatchAsync(decision, path, ctx.RequestAborted);
            await next(ctx);
            return;
        }

        log.LogInformation(
            "edge: {Verdict} {Ip} {Path} ({Reason})", decision.Verdict, ip, path, decision.Reason ?? "-");

        ctx.Response.StatusCode = decision.StatusCode;

        switch (decision.Verdict)
        {
            case EdgeVerdict.BlockOperator when decision.Location is not null:
                ctx.Response.Headers.Location = decision.Location;
                await ctx.Response.WriteAsync(string.Empty);
                break;

            case EdgeVerdict.BlockEngine:
                if (decision.Location is not null) ctx.Response.Headers.Location = decision.Location;
                if (decision.ExpiresAt is { } expires)
                {
                    var seconds = Math.Max(1, (int)Math.Ceiling((expires - now).TotalSeconds));
                    ctx.Response.Headers.RetryAfter = seconds.ToString();
                }
                await ctx.Response.WriteAsJsonAsync(new BlockedBody(
                    "blocked_by_policy",
                    decision.Reason,
                    decision.ExpiresAt?.ToString("O"),
                    "This decision was made automatically from the responses your source produced. " +
                    "If it is wrong, an operator can clear it."));
                break;

            case EdgeVerdict.BlockRule:
                // The response names the rule by id, not by pattern. The id is
                // enough for an operator — the page shows both side by side —
                // while the pattern in a 403 body tells an anonymous visitor
                // exactly which payload to change. The pattern goes to the log
                // and to the alert, which are the operator's channels.
                await ctx.Response.WriteAsJsonAsync(new BlockedBody(
                    "blocked_by_rule",
                    decision.Reason,
                    null,
                    "This path matches a rule written for this site. If it is wrong, " +
                    "the operator who wrote it can remove it."));
                break;

            case EdgeVerdict.GeoReject:
                await ctx.Response.WriteAsJsonAsync(new BlockedBody(
                    "region_not_supported",
                    decision.Reason,
                    null,
                    "Location is inferred from the address, not known about you; VPNs and misattributed " +
                    "ranges are wrong sometimes. If you are a real customer, an operator can allow you in."));
                break;

            default:
                await ctx.Response.WriteAsync(string.Empty);
                break;
        }
    }
}

internal sealed record BlockedBody(string Error, string? Reason, string? ExpiresAt, string Note);
