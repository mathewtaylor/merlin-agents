using Merlin.Agent.Core.Contracts;

namespace Merlin.Agent.Core.Collection;

/// <summary>
/// Turns each platform's own time-synchronisation report into an A.8.17 reading.
/// </summary>
/// <remarks>
/// <para>
/// <b>What the operating system SAYS, never a measurement.</b> The agent contacts no time server:
/// a network call to measure the clock is exactly the kind of traffic this agent does not make on
/// somebody's machine. Merlin measures the error itself, from the signed timestamp and the
/// correction the agent states it applied. This reading answers the other half of A.8.17 — is
/// anything keeping the clock right.
/// </para>
/// <para>
/// <b>An output this parser does not recognise is <c>null</c>, never "not synchronised".</b>
/// <c>w32tm</c> localises its labels, so a German Windows prints no <c>Source:</c> line this parser
/// can find; reporting that as unsynchronised would fail a correctly configured machine for the
/// language it speaks. The not-observed rule, applied to a time source.
/// </para>
/// <para>
/// <b>Pure and static, like <see cref="WindowsPasswordPolicy"/>.</b> Running the command lives in
/// the host reader; deciding what its output MEANS lives here, where a fixture can reach it.
/// </para>
/// </remarks>
public static class TimeSyncStatus
{
    /// <summary>
    /// The sources <c>w32tm</c> names when nothing is synchronising the clock.
    /// </summary>
    private static readonly string[] _windowsUnsynchronisedSources =
    [
        "Local CMOS Clock",
        "Free-running System Clock",
    ];

    /// <summary>
    /// Reads <c>w32tm /query /status</c>.
    /// </summary>
    /// <remarks>
    /// The source is the deciding line: a machine taking time from a domain controller or an NTP
    /// peer names it, and one keeping its own time names the local CMOS or free-running clock.
    /// <c>Leap Indicator: 3</c> is the protocol's own "not synchronised" and is honoured too. A
    /// stopped Windows Time service makes the command fail, which the host reader turns into
    /// <c>null</c> — not observed, not a failure.
    /// </remarks>
    /// <param name="output">The command's output, or null when it could not run.</param>
    /// <returns>The reading, or null when nothing was recognised.</returns>
    public static AgentTimeSyncReading? ParseWindows(string? output)
    {
        if (string.IsNullOrWhiteSpace(output))
        {
            return null;
        }

        string? source = Value(output, "Source:");
        string? leap = Value(output, "Leap Indicator:");

        if (source is null && leap is null)
        {
            return null;
        }

        bool unsynchronised =
            (source is not null
                && _windowsUnsynchronisedSources.Any(local =>
                    source.Contains(local, StringComparison.OrdinalIgnoreCase)))
            || (leap is not null && leap.StartsWith('3'));

        return new AgentTimeSyncReading(!unsynchronised, source);
    }

    /// <summary>
    /// Reads <c>timedatectl show</c>'s <c>NTPSynchronized</c> property, and the server name where
    /// <c>systemd-timesyncd</c> reports one.
    /// </summary>
    /// <remarks>
    /// <c>NTPSynchronized</c> is the kernel's own flag, so it holds whichever daemon set it —
    /// <c>timesyncd</c>, <c>chrony</c> or <c>ntpd</c>. The server name comes only from
    /// <c>timesyncd</c>; a machine running <c>chrony</c> reports synchronised with no source, which
    /// is true rather than missing.
    /// </remarks>
    /// <param name="show">The output of <c>timedatectl show</c>, or null.</param>
    /// <param name="timesyncServer">The output of <c>timedatectl show-timesync -p ServerName --value</c>, or null.</param>
    /// <returns>The reading, or null when nothing was recognised.</returns>
    public static AgentTimeSyncReading? ParseLinux(string? show, string? timesyncServer)
    {
        string? flag = show is null ? null : Value(show, "NTPSynchronized=");

        bool? synchronised = flag?.ToUpperInvariant() switch
        {
            "YES" => true,
            "NO" => false,
            _ => null,
        };

        string? source = string.IsNullOrWhiteSpace(timesyncServer) ? null : timesyncServer.Trim();

        return synchronised is null && source is null
            ? null
            : new AgentTimeSyncReading(synchronised, source);
    }

    /// <summary>
    /// Reads <c>systemsetup -getusingnetworktime</c> and <c>-getnetworktimeserver</c>.
    /// </summary>
    /// <remarks>
    /// <b>macOS reports whether network time is switched ON, not whether it has synchronised</b> —
    /// <c>timed</c> exposes no such flag at machine scope. So "On" is reported as synchronised, and
    /// Merlin's measured clock error is what catches an "On" machine whose time is nonetheless
    /// wrong. Merlin's check description says so.
    /// </remarks>
    /// <param name="usingNetworkTime">The output of <c>-getusingnetworktime</c>, or null.</param>
    /// <param name="server">The output of <c>-getnetworktimeserver</c>, or null.</param>
    /// <returns>The reading, or null when nothing was recognised.</returns>
    public static AgentTimeSyncReading? ParseMacOs(string? usingNetworkTime, string? server)
    {
        string? state = usingNetworkTime is null ? null : Value(usingNetworkTime, "Network Time:");

        bool? on = state?.ToUpperInvariant() switch
        {
            "ON" => true,
            "OFF" => false,
            _ => null,
        };

        string? source = server is null ? null : Value(server, "Network Time Server:");

        return on is null && source is null ? null : new AgentTimeSyncReading(on, source);
    }

    /// <summary>The trimmed text after <paramref name="label"/> on the first line that starts with it.</summary>
    private static string? Value(string output, string label)
    {
        foreach (string raw in output.Split('\n'))
        {
            string line = raw.Trim();

            if (line.StartsWith(label, StringComparison.OrdinalIgnoreCase))
            {
                string value = line[label.Length..].Trim();
                return value.Length == 0 ? null : value;
            }
        }

        return null;
    }
}
