using System.Net.Http;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using OpenWaf.Edge.Startup;
using OpenWaf.Infrastructure.Persistence;

namespace OpenWaf.Tests.Integration;

/// <summary>
/// Startup order, measured rather than intended.
///
/// Hosted services are started in registration order, and the schema step is one
/// of them. The alert push queue's worker was registered above it, so on a cold
/// start its first queue sweep read <c>alert_push_queue</c> out of a database this
/// same process had not created yet. Nothing crashed — the worker counts what it
/// cannot read — but the sentence it left behind was the operator's answer:
/// <c>alertWebhookLastError</c> carried "SQLite Error 1: 'no such table:
/// alert_push_queue'", and the state page blamed the webhook endpoint for the
/// edge's own startup order. A failure that names the wrong component is worse
/// than no failure, because it sends the operator to fix the wrong thing.
/// </summary>
public sealed class StartupOrderTests
{
    private static async Task<JsonElement> StateAsync(EdgeFixture f)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/admin-api/state");
        request.Headers.TryAddWithoutValidation("X-Admin-Token", EdgeFixture.AdminToken);
        using var response = await f.Client.SendAsync(request);
        response.EnsureSuccessStatusCode();
        return JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement.Clone();
    }

    [Fact]
    public async Task The_schema_step_is_registered_before_every_worker_that_touches_its_tables()
    {
        await using var f = new EdgeFixture(alertWebhookPath: "/hook");
        var hosts = f.Factory.Services.GetServices<IHostedService>().ToList();

        int IndexOf<T>() => hosts.FindIndex(h => h is T);
        var warmer = IndexOf<EdgeStateWarmer>();
        Assert.True(warmer >= 0, "the schema step is not a hosted service of this edge");

        // Every one of these reads or writes a table the warmer creates. The
        // assertion is on the order, not on the count: a worker added tomorrow
        // above the warmer reproduces the defect this test exists for.
        foreach (var (name, index) in new (string, int)[]
        {
            ("AlertNotifier", IndexOf<AlertNotifier>()),
            ("ObservationWriter", IndexOf<ObservationWriter>()),
            ("RetentionWorker", IndexOf<RetentionWorker>()),
            ("NetblockWatcher", IndexOf<NetblockWatcher>()),
            ("PendingBanRetryWorker", IndexOf<PendingBanRetryWorker>())
        })
        {
            Assert.True(index >= 0, $"{name} is not a hosted service of this edge");
            Assert.True(warmer < index,
                $"{name} starts at {index}, before the schema step at {warmer}: "
                + $"its first read can hit a table this process has not created. Hosts: "
                + string.Join(", ", hosts.Select(h => h.GetType().Name)));
        }
    }

    [Fact]
    public async Task A_cold_start_with_a_webhook_configured_blames_nobody_for_the_edge_own_startup()
    {
        await using var f = new EdgeFixture(alertWebhookPath: "/hook");
        // The queue sweep runs the moment the worker starts. Give it the moment
        // it would have taken to fail, then ask what the edge thinks went wrong:
        // an empty queue is not a failure, and a missing table is.
        await Task.Delay(500);
        var state = await StateAsync(f);
        Assert.Equal(0, state.GetProperty("alertWebhookFailures").GetInt32());
        Assert.Equal(JsonValueKind.Null, state.GetProperty("alertWebhookLastError").ValueKind);
        Assert.Equal(0, state.GetProperty("alertPushPending").GetInt32());
    }
}
