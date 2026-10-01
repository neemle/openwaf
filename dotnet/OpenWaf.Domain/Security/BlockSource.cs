namespace OpenWaf.Domain.Security;

/// <summary>
/// Provenance of a block. Required by the owner ruling that manual and
/// automatic blocking are a TOGGLE, not a replacement: the two kinds differ
/// in every way that matters (expiry, explainability, what a clear operation
/// is allowed to touch), so the distinction lives on the row, not in a
/// separate table.
/// </summary>
public enum BlockSource
{
    /// <summary>Entered by a human operator. Never expires.</summary>
    Operator = 0,

    /// <summary>Issued by the streak engine. Always carries an expiry.</summary>
    Engine = 1
}
