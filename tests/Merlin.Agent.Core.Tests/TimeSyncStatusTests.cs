using Merlin.Agent.Core.Collection;
using Merlin.Agent.Core.Contracts;
using Xunit;

namespace Merlin.Agent.Core.Tests;

/// <summary>
/// Tests for reading each platform's time-synchronisation status (A.8.17).
/// </summary>
/// <remarks>
/// The rule that matters: an output the parser does not recognise is NOT OBSERVED, never
/// "not synchronised" — a localised Windows must not fail for the language it speaks.
/// </remarks>
public sealed class TimeSyncStatusTests
{
    private const string WindowsDomainSynced = """
        Leap Indicator: 0(no warning)
        Stratum: 4 (secondary reference - syncd by (S)NTP)
        Precision: -23 (119.209ns per tick)
        Last Successful Sync Time: 02/12/2026 09:14:07
        Source: dc01.corp.example
        Poll Interval: 10 (1024s)
        """;

    private const string WindowsLocalClock = """
        Leap Indicator: 3(not synchronized)
        Stratum: 0 (unspecified)
        Last Successful Sync Time: unspecified
        Source: Local CMOS Clock
        """;

    [Fact]
    public void AWindowsMachineFollowingADomainControllerIsSynchronised()
    {
        AgentTimeSyncReading? reading = TimeSyncStatus.ParseWindows(WindowsDomainSynced);

        Assert.Equal(new AgentTimeSyncReading(true, "dc01.corp.example"), reading);
    }

    [Fact]
    public void AWindowsMachineOnItsOwnClockIsNotSynchronised()
    {
        AgentTimeSyncReading? reading = TimeSyncStatus.ParseWindows(WindowsLocalClock);

        Assert.Equal(new AgentTimeSyncReading(false, "Local CMOS Clock"), reading);
    }

    [Fact]
    public void AFreeRunningWindowsClockIsNotSynchronised() =>
        Assert.False(TimeSyncStatus.ParseWindows("Source: Free-running System Clock")!.Synchronised);

    [Fact]
    public void ALeapIndicatorOfThreeIsNotSynchronisedWhateverTheSource() =>
        Assert.False(TimeSyncStatus.ParseWindows("Leap Indicator: 3(not synchronized)\nSource: time.windows.com,0x9")!.Synchronised);

    /// <summary>A German Windows prints labels this parser cannot find — not observed, not a failure.</summary>
    [Fact]
    public void ALocalisedWindowsOutputIsNotObserved() =>
        Assert.Null(TimeSyncStatus.ParseWindows("Quelle: Local CMOS Clock\nSprungindikator: 3"));

    [Fact]
    public void AStoppedWindowsTimeServiceIsNotObserved() =>
        Assert.Null(TimeSyncStatus.ParseWindows(null));

    [Fact]
    public void ALinuxMachineTheKernelSaysIsSynchronisedIsSynchronised()
    {
        AgentTimeSyncReading? reading = TimeSyncStatus.ParseLinux(
            "Timezone=Europe/London\nNTP=yes\nNTPSynchronized=yes\n", "ntp.ubuntu.com\n");

        Assert.Equal(new AgentTimeSyncReading(true, "ntp.ubuntu.com"), reading);
    }

    [Fact]
    public void ALinuxMachineUnderChronyIsSynchronisedWithNoSource()
    {
        AgentTimeSyncReading? reading = TimeSyncStatus.ParseLinux("NTPSynchronized=yes", null);

        Assert.Equal(new AgentTimeSyncReading(true, null), reading);
    }

    [Fact]
    public void AnUnsynchronisedLinuxMachineIsNotSynchronised() =>
        Assert.False(TimeSyncStatus.ParseLinux("NTP=no\nNTPSynchronized=no", null)!.Synchronised);

    [Fact]
    public void ALinuxMachineWithoutSystemdIsNotObserved() =>
        Assert.Null(TimeSyncStatus.ParseLinux(null, null));

    [Fact]
    public void AMacWithNetworkTimeOnIsSynchronised()
    {
        AgentTimeSyncReading? reading = TimeSyncStatus.ParseMacOs(
            "Network Time: On", "Network Time Server: time.apple.com");

        Assert.Equal(new AgentTimeSyncReading(true, "time.apple.com"), reading);
    }

    [Fact]
    public void AMacWithNetworkTimeOffIsNotSynchronised() =>
        Assert.False(TimeSyncStatus.ParseMacOs("Network Time: Off", null)!.Synchronised);

    [Fact]
    public void AMacThatRefusedTheCommandIsNotObserved() =>
        Assert.Null(TimeSyncStatus.ParseMacOs("You need administrator access to run this tool... exiting!", null));

    [Fact]
    public void TheMergeAddsTheReadingAndNeverClearsOne()
    {
        AgentReportPayload payload = new(
            DateTimeOffset.UnixEpoch, "test", null, AgentPlatform.Linux, "host",
            null, null, null, null, null, null, null,
            null, null, null, null, null, null, null);

        AgentTimeSyncReading synced = new(true, "ntp.ubuntu.com");

        Assert.Equal(synced, new SupplementalReadings(TimeSync: synced).MergeInto(payload).TimeSync);
        Assert.Equal(synced, new SupplementalReadings().MergeInto(payload with { TimeSync = synced }).TimeSync);
    }
}
