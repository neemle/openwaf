using Microsoft.EntityFrameworkCore;
using OpenWaf.Infrastructure.Persistence;

namespace OpenWaf.Edge.Startup;

/// <summary>
/// Brings the durable state up before the first request is served: schema,
/// then the guard's first snapshot.
///
/// The order matters. If the edge starts serving with an empty snapshot
/// because the database was still coming up, every operator block is
/// momentarily invisible — which is the one moment an abusive source is
/// guaranteed to be probing.
/// </summary>
internal sealed class EdgeStateWarmer(
    IServiceScopeFactory scopeFactory,
    EdgeStateStore state,
    ILogger<EdgeStateWarmer> log) : IHostedService
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        using var scope = scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<OpenWafDbContext>();

        var provider = Environment.GetEnvironmentVariable("OPENWAF_DB_PROVIDER");
        if (!string.Equals(provider, "external", StringComparison.OrdinalIgnoreCase))
        {
            await db.Database.EnsureCreatedAsync(cancellationToken);
        }

        await state.WarmUpAsync(cancellationToken);
        log.LogInformation(
            "edge: warmed up — {Operator} operator blocks, {Engine} engine bans, {Allow} allow entries",
            state.Current.OperatorBlocks.Count, state.Current.EngineBans.Count, state.Current.AllowEntries.Count);
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
