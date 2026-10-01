namespace OpenWaf.Domain.Engine;

/// <summary>What the upstream's answer means for the streak engine.</summary>
public enum ResponseClass
{
    /// <summary>Neither a refusal nor a server error (2xx, 3xx) — resets a streak.</summary>
    Neutral = 0,

    /// <summary>A refusal (4xx by default). Counts toward a ban.</summary>
    Refusal = 1,

    /// <summary>A server error (5xx by default). Counts toward an alert only.</summary>
    ServerError = 2
}
