namespace OpenWaf.Domain.Policy;

/// <summary>How the country pillar answers. Off keeps geo as pure
/// enrichment; the two list modes make it a rejection policy.</summary>
public enum GeoMode
{
    Off = 0,
    /// <summary>Reject sources whose country is listed as denied.</summary>
    DenyList = 1,
    /// <summary>Reject everything except sources whose country is listed as allowed.</summary>
    AllowList = 2
}
