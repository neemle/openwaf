namespace OpenWaf.Domain.Policy;

/// <summary>
/// What a policy value is allowed to be, said once.
///
/// Before this existed the admin API answered 200 to anything. Two different
/// failures hid behind that:
///
///  * a value the code did not want was dropped without a word — the operator
///    saw "200 OK", the policy in the response was the old one, and nothing in
///    the body or the log said the write had been ignored;
///  * a value the code did want was stored and obeyed literally, including
///    engineBlockStatus=1000, which the edge then tried to put on the wire:
///    the client got no HTTP response at all ("curl: (1) Unsupported HTTP/1
///    subversion in response"), so one typo in one admin call turns every
///    banned visitor into a connection error.
///
/// So the range lives here, next to the reason for it, and both the admin
/// endpoint and the DB override path check the same numbers. A rejected value
/// is a 400 that names the key and the range — the same shape the mode and geo
/// fields already used, and the same shape the state TTL uses at startup.
/// </summary>
public static class PolicyBounds
{
    /// <summary>N. 0 or negative is not "never ban" — that is mode=Off — it is a
    /// streak that can never mature, which is exactly the silent no-op this
    /// class exists to stop. The ceiling keeps one operator call from turning
    /// the guard off by asking for a threshold no source will ever reach.</summary>
    public const int StreakThresholdMin = 1, StreakThresholdMax = 1000;

    /// <summary>M. Minutes, so the floor is well under a second and the ceiling
    /// is a day: a longer window is not a streak, it is a permanent record, and
    /// permanent records are what the observation table is for.</summary>
    public const double StreakWindowMinutesMin = 0.01, StreakWindowMinutesMax = 1440;

    /// <summary>How long a ban lives. Ceiling is a week, matching the retention
    /// window: a ban that outlives its own evidence row is a ban nobody can
    /// explain.</summary>
    public const double BanDurationMinutesMin = 0.01, BanDurationMinutesMax = 10_080;

    /// <summary>The in-memory map bound. Below 1 the guard tracks nobody; above
    /// a million the operator has asked the edge to grow the process, which is
    /// the denial-of-service this bound exists to prevent.</summary>
    public const int MaxTrackedSourcesMin = 1, MaxTrackedSourcesMax = 1_000_000;

    /// <summary>Source-key granularity. The floor is the point: a /0 key is the
    /// literal string "*" and every IPv4 address on the internet shares one
    /// streak and one ban — measured, one 404 from one address banned the key
    /// "*" and the next three addresses were refused on their first request.
    /// An /8 is the largest thing that is still one provider's allocation;
    /// below that a single key is most of the address space. IPv6 keeps its
    /// documented /64 default and allows down to an /32 provider block.</summary>
    public const int Ipv4KeyPrefixLengthMin = 8, Ipv4KeyPrefixLengthMax = 32;
    public const int Ipv6KeyPrefixLengthMin = 32, Ipv6KeyPrefixLengthMax = 128;

    /// <summary>The volume budget, requests per source per window (OPEN-56).
    /// The floor is 1, not 0: 0 is not "no limit", it is "refuse every
    /// request", and the way to say no limit is rateMode=Off. The ceiling is
    /// the same argument the streak threshold uses — a number no source will
    /// ever reach is the pillar switched off by arithmetic, with the mode still
    /// reading Enforce.</summary>
    public const int RateLimitPerWindowMin = 1, RateLimitPerWindowMax = 100_000;

    /// <summary>How long that budget lasts, in seconds. Below a second the
    /// window is shorter than the snapshot's own propagation delay, so the
    /// limit is enforced by a counter that is already stale when it is read.
    /// Above an hour it is not a rate limit but a quota, and the lever for a
    /// longer sentence is the ban duration the breach already writes.</summary>
    public const double RateWindowSecondsMin = 1, RateWindowSecondsMax = 3_600;

    /// <summary>The status the edge answers for a ban. It has to be a status
    /// that means "you are not getting this": 400-599. Anything else is either
    /// unsendable (1000 closed the connection) or a lie (200 says the request
    /// worked while the body says blocked_by_policy).</summary>
    public const int BlockStatusMin = 400, BlockStatusMax = 599;

    /// <summary>The one non-4xx the operator block may answer, because 301 is
    /// the reference behaviour: a redirect to a honey-pot target. Any other
    /// 3xx would be a redirect with no Location, which is not a redirect.</summary>
    /// <summary>How many live engine bans inside one block make it a candidate
    /// the operator is shown (OPEN-67). 0 is off, and it is a value rather than
    /// a mistake: the watch only ever suggests, so an operator who does not want
    /// suggestions can say so. The ceiling is the streak threshold's argument —
    /// a number no edge will reach is the watch switched off by arithmetic, with
    /// the surface still answering as if it were on.</summary>
    public const int NetblockCandidateBansMin = 0, NetblockCandidateBansMax = 1000;

    /// <summary>The block a candidate is written as. The v4 floor is /8 because
    /// below that a "block" is most of the address space, and banning that is a
    /// shutdown dressed as a range — the same reason the block form itself
    /// refuses 0.0.0.0/0. The ceiling is /31 because a single address is an
    /// address, and the block list already has a row shape for that.</summary>
    public const int NetblockPrefixV4Min = 8, NetblockPrefixV4Max = 31;

    /// <summary>v6 keeps the same shape: /29 is about the smallest allocation a
    /// registry hands out, and /127 is one address again.</summary>
    public const int NetblockPrefixV6Min = 29, NetblockPrefixV6Max = 127;

    public const int OperatorRedirectStatus = 301;

    /// <summary>A status the HTTP/1.1 wire format can carry. Kestrel accepts
    /// 100-999 and nothing else; outside that the response never reaches the
    /// client. This is the last line of defence, not the first — the API
    /// refuses these values long before they get here.</summary>
    public const int SendableStatusMin = 100, SendableStatusMax = 999;

    /// <summary>A status range is a classifier over real responses. 100-599 is
    /// the whole space of statuses a server can answer; a range outside it
    /// matches nothing, which would silently retire a pillar.</summary>
    public const int ClassifiableStatusMin = 100, ClassifiableStatusMax = 599;

    public static bool StreakThresholdOk(int v) => v is >= StreakThresholdMin and <= StreakThresholdMax;
    public static bool StreakWindowMinutesOk(double v) => v is >= StreakWindowMinutesMin and <= StreakWindowMinutesMax;
    public static bool BanDurationMinutesOk(double v) => v is >= BanDurationMinutesMin and <= BanDurationMinutesMax;
    public static bool MaxTrackedSourcesOk(int v) => v is >= MaxTrackedSourcesMin and <= MaxTrackedSourcesMax;
    public static bool Ipv4KeyPrefixLengthOk(int v) => v is >= Ipv4KeyPrefixLengthMin and <= Ipv4KeyPrefixLengthMax;
    public static bool Ipv6KeyPrefixLengthOk(int v) => v is >= Ipv6KeyPrefixLengthMin and <= Ipv6KeyPrefixLengthMax;
    public static bool RateLimitPerWindowOk(int v) => v is >= RateLimitPerWindowMin and <= RateLimitPerWindowMax;
    public static bool RateWindowSecondsOk(double v) => v is >= RateWindowSecondsMin and <= RateWindowSecondsMax;
    public static bool NetblockCandidateBansOk(int v) => v is >= NetblockCandidateBansMin and <= NetblockCandidateBansMax;
    public static bool NetblockPrefixV4Ok(int v) => v is >= NetblockPrefixV4Min and <= NetblockPrefixV4Max;
    public static bool NetblockPrefixV6Ok(int v) => v is >= NetblockPrefixV6Min and <= NetblockPrefixV6Max;

    public static bool EngineBlockStatusOk(int v) => v is >= BlockStatusMin and <= BlockStatusMax;
    public static bool OperatorBlockStatusOk(int v) =>
        v == OperatorRedirectStatus || (v is >= BlockStatusMin and <= BlockStatusMax);
    public static bool IsSendableStatus(int status) => status is >= SendableStatusMin and <= SendableStatusMax;

    /// <summary>The range as an operator reads it in a 400 body.</summary>
    public static string RangeOf(string key) => key switch
    {
        "streakThreshold" => $"{StreakThresholdMin}..{StreakThresholdMax}",
        "streakWindowMinutes" => $"{StreakWindowMinutesMin}..{StreakWindowMinutesMax}",
        "banDurationMinutes" => $"{BanDurationMinutesMin}..{BanDurationMinutesMax}",
        "maxTrackedSources" => $"{MaxTrackedSourcesMin}..{MaxTrackedSourcesMax}",
        "ipv4KeyPrefixLength" => $"{Ipv4KeyPrefixLengthMin}..{Ipv4KeyPrefixLengthMax}",
        "ipv6KeyPrefixLength" => $"{Ipv6KeyPrefixLengthMin}..{Ipv6KeyPrefixLengthMax}",
        "engineBlockStatus" => $"{BlockStatusMin}..{BlockStatusMax}",
        "rateLimitPerWindow" => $"{RateLimitPerWindowMin}..{RateLimitPerWindowMax}",
        "rateWindowSeconds" => $"{RateWindowSecondsMin}..{RateWindowSecondsMax}",
        "netblockCandidateBans" => $"{NetblockCandidateBansMin}..{NetblockCandidateBansMax}",
        "netblockPrefixV4" => $"{NetblockPrefixV4Min}..{NetblockPrefixV4Max}",
        "netblockPrefixV6" => $"{NetblockPrefixV6Min}..{NetblockPrefixV6Max}",

        "operatorBlockStatus" => $"{OperatorRedirectStatus} or {BlockStatusMin}..{BlockStatusMax}",
        "refusalRange" or "serverErrorRange" =>
            $"low-high with {ClassifiableStatusMin} <= low <= high <= {ClassifiableStatusMax}",
        _ => "a defined value"
    };

    /// <summary>True when a stored row or a request field for this key is
    /// usable. Unknown keys are the caller's business, not this one's.</summary>
    public static bool ValueOk(string key, string? value) => value is not null && key switch
    {
        "streakThreshold" => int.TryParse(value, out var v) && StreakThresholdOk(v),
        "streakWindowMinutes" => double.TryParse(value, out var v) && StreakWindowMinutesOk(v),
        "banDurationMinutes" => double.TryParse(value, out var v) && BanDurationMinutesOk(v),
        "maxTrackedSources" => int.TryParse(value, out var v) && MaxTrackedSourcesOk(v),
        "ipv4KeyPrefixLength" => int.TryParse(value, out var v) && Ipv4KeyPrefixLengthOk(v),
        "ipv6KeyPrefixLength" => int.TryParse(value, out var v) && Ipv6KeyPrefixLengthOk(v),
        "engineBlockStatus" => int.TryParse(value, out var v) && EngineBlockStatusOk(v),
        "rateLimitPerWindow" => int.TryParse(value, out var v) && RateLimitPerWindowOk(v),
        "rateWindowSeconds" => double.TryParse(value, out var v) && RateWindowSecondsOk(v),
        "netblockCandidateBans" => int.TryParse(value, out var v) && NetblockCandidateBansOk(v),
        "netblockPrefixV4" => int.TryParse(value, out var v) && NetblockPrefixV4Ok(v),
        "netblockPrefixV6" => int.TryParse(value, out var v) && NetblockPrefixV6Ok(v),

        "operatorBlockStatus" => int.TryParse(value, out var v) && OperatorBlockStatusOk(v),
        "refusalRange" or "serverErrorRange" => StatusRange.TryParse(value, out var r)
            && r.Low >= ClassifiableStatusMin && r.High <= ClassifiableStatusMax,
        _ => true
    };
}
