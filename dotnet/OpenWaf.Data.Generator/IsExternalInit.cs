// netstandard2.0 has no IsExternalInit, which the compiler needs for `init`
// accessors in records. Roslyn analyzers target netstandard2.0 so they load in
// every compiler; this is the standard shim, and the neighbouring project ships
// the same one (~/work/tskr/app/lib/IsExternalInit.cs).
using System.ComponentModel;

namespace System.Runtime.CompilerServices;

[EditorBrowsable(EditorBrowsableState.Never)]
internal static class IsExternalInit
{
}
