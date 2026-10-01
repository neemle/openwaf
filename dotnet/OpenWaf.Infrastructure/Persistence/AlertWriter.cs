using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using OpenWaf.Domain.Security;

namespace OpenWaf.Infrastructure.Persistence;

/// <summary>
/// Raises operator-visible alerts. Two kinds exist and they mean different
/// things: <c>server_error_streak</c> is "your upstream is failing" (Q3: never
/// a reason to ban, always a reason to look), and <c>candidate_ban</c> is "the
/// engine would have banned this source" — which is what makes Observe mode
/// worth having, because without it a dry run is invisible.
/// </summary>
public sealed class AlertWriter
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<AlertWriter> _log;

    public AlertWriter(IServiceScopeFactory scopeFactory, ILogger<AlertWriter> log)
    {
        _scopeFactory = scopeFactory;
        _log = log;
    }

    public async Task RaiseAsync(
        string kind,
        string sourceKey,
        int count,
        int? statusCode,
        string? path,
        string detail,
        CancellationToken ct = default)
    {
        try
        {
            using var scope = _scopeFactory.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<OpenWafDbContext>();
            db.Alerts.Add(new EdgeAlert
            {
                Kind = kind,
                SourceKey = sourceKey,
                Count = count,
                LastStatusCode = statusCode,
                LastPath = path,
                Detail = detail.Length > 1024 ? detail[..1024] : detail,
                CreatedAt = DateTimeOffset.UtcNow
            });
            await db.SaveChangesAsync(ct);
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "AlertWriter: could not persist a {Kind} alert for {Key}.", kind, sourceKey);
        }
    }
}
