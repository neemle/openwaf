using OpenWaf.Domain.Security;
using OpenWaf.Infrastructure.Persistence;

namespace OpenWaf.Tests.Unit;

/// <summary>
/// The push timeout is the bound on how long one dead endpoint may hold a queue
/// worker, so it is parsed the way the other startup-parsed bounds are: a typo
/// stops the process and names the key. A 0-second timeout drops every push and
/// a 600-second one parks the worker on an endpoint that is not answering —
/// neither is what the operator typed, and both look like a quiet night.
/// </summary>
public sealed class AlertWebhookBoundsTests
{
    [Theory]
    [InlineData(null, 5)]
    [InlineData("", 5)]
    [InlineData("   ", 5)]
    [InlineData("1", 1)]
    [InlineData(" 7 ", 7)]
    [InlineData("60", 60)]
    public void Unset_means_five_and_a_whole_number_means_what_it_says(string? configured, int expected)
        => Assert.Equal(expected, AlertNotifier.ParseTimeoutSeconds(configured));

    [Theory]
    [InlineData("0")]
    [InlineData("-5")]
    [InlineData("61")]
    [InlineData("600")]
    [InlineData("abc")]
    [InlineData("5.5")]
    [InlineData("5s")]
    public void Anything_else_names_the_key_and_refuses_to_start(string configured)
    {
        var ex = Assert.Throws<InvalidOperationException>(() => AlertNotifier.ParseTimeoutSeconds(configured));
        Assert.Contains("OpenWaf:Alerts:WebhookTimeoutSeconds", ex.Message);
        Assert.Contains(configured, ex.Message);
    }

    [Theory]
    [InlineData(null, false)]
    [InlineData("", false)]
    [InlineData("   ", false)]
    [InlineData("https://hooks.example.test/abc", true)]
    public void An_empty_endpoint_is_no_endpoint(string? url, bool configured)
    {
        var notifier = Build(url);
        Assert.Equal(configured, notifier.IsConfigured);
    }

    [Fact]
    public void The_endpoint_is_reported_as_a_host_never_as_a_url()
    {
        // A webhook URL carries its secret in the path — that is how the common
        // providers work — and this value is echoed to the operator page.
        var notifier = Build("https://hooks.example.test/notify/secret-token-123");
        Assert.Equal("hooks.example.test", notifier.WebhookHost);
    }

    [Fact]
    public void A_push_dropped_for_a_full_queue_is_counted_and_not_silently_lost()
    {
        // The queue is bounded on purpose — an edge under a 5xx storm raises
        // alerts faster than a third-party endpoint accepts them, and an
        // unbounded queue turns an outage into an out-of-memory process. The
        // alternative to counting the overflow is the failure this project has
        // already measured twice: a loss that looks like a quiet night.
        var health = new DurabilityHealth();
        var notifier = new AlertNotifier(
            health,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<AlertNotifier>.Instance,
            "https://hooks.example.test/notify", 5);
        var alert = new EdgeAlert
        {
            Kind = "server_error_streak", SourceKey = "203.0.113.9", Count = 3,
            LastStatusCode = 502, LastPath = "/checkout", Detail = "d",
            CreatedAt = DateTimeOffset.UtcNow
        };
        // Nothing drains this queue — the worker is not running — so every write
        // past the capacity is an overflow.
        for (var i = 0; i < 2000; i++) notifier.Enqueue(alert);

        var pillar = health.Get(AlertNotifier.Pillar);
        Assert.True(pillar.EntriesLost >= 1000, pillar.ToString());
        Assert.True(pillar.Failing, pillar.ToString());
        Assert.Contains("queue was full", pillar.LastError);
    }

    private static AlertNotifier Build(string? url) => new(
        new DurabilityHealth(),
        Microsoft.Extensions.Logging.Abstractions.NullLogger<AlertNotifier>.Instance,
        url, 5);
}
