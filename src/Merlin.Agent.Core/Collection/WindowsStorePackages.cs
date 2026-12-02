namespace Merlin.Agent.Core.Collection;

/// <summary>
/// Decides which Microsoft Store (MSIX) packages in osquery's <c>programs</c> table are part of
/// Windows rather than programs somebody chose to install.
/// </summary>
/// <remarks>
/// <para>
/// <b>Why.</b> On a current Windows 11 build the table carries every Store package beside the
/// installed programs: Copilot, Game Bar, the Bing apps, the print dialog, the app runtimes, and
/// packages named only by their identity. A laptop reported well over a hundred of them, none
/// installed by its user, and the organisation's approved list became a list of Windows parts.
/// </para>
/// <para>
/// <b>Only MSIX rows are judged</b> — a row with an empty <c>package_family_name</c> is an
/// ordinary installed program and is always kept; Merlin's own server-side rule handles the
/// runtimes among those. Among MSIX rows the agent leaves out:
/// </para>
/// <list type="bullet">
/// <item>anything published by Microsoft, or carrying only a signing subject (<c>CN=…</c>) as
/// publisher — the inbox apps and frameworks that ship with Windows;</item>
/// <item>a package whose name is still its identity (no spaces, dotted: <c>AppUp.IntelGraphicsExperience</c>)
/// — the vendor never gave it a display name, which is what a hardware-vendor component looks
/// like, not an app somebody opens.</item>
/// </list>
/// <para>
/// A third-party Store app with a display name (a chat client, a music player) is kept: the
/// organisation does need to decide about those.
/// </para>
/// </remarks>
public static class WindowsStorePackages
{
    /// <summary>The column osquery fills for an MSIX package and leaves empty otherwise.</summary>
    public const string PackageFamilyColumn = "package_family_name";

    /// <summary>Whether a <c>programs</c> row is a Windows Store system package.</summary>
    /// <param name="row">The row.</param>
    /// <returns><c>true</c> when the row should not be sent.</returns>
    public static bool IsSystemPackage(IReadOnlyDictionary<string, string> row)
    {
        ArgumentNullException.ThrowIfNull(row);

        if (!row.TryGetValue(PackageFamilyColumn, out string? family) || string.IsNullOrWhiteSpace(family))
        {
            return false;
        }

        string publisher = row.TryGetValue("publisher", out string? p) ? p.Trim() : string.Empty;

        if (publisher.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase)
            || publisher.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        string name = row.TryGetValue("name", out string? n) ? n.Trim() : string.Empty;
        return name.Length > 0 && name.Contains('.', StringComparison.Ordinal) && !name.Any(char.IsWhiteSpace);
    }
}
