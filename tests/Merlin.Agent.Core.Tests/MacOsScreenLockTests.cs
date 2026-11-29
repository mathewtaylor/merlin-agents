using Merlin.Agent.Core.Collection;
using Merlin.Agent.Core.Contracts;
using Xunit;

namespace Merlin.Agent.Core.Tests;

/// <summary>
/// Tests for the macOS screen-lock reading (merlin #440).
/// </summary>
/// <remarks>
/// <b>The dangerous failure is a pass invented from a half-read.</b> The timeout is the screen-saver
/// delay plus the password delay; either one missing, or a screen saver that never starts, must be
/// not observed rather than a number.
/// </remarks>
public sealed class MacOsScreenLockTests
{
    private static string Rows(string? enabled, string? grace, string? idle)
    {
        List<string> rows = [];

        if (enabled is not null)
        {
            rows.Add($$"""{"k":"enabled","v":"{{enabled}}"}""");
        }

        if (grace is not null)
        {
            rows.Add($$"""{"k":"grace","v":"{{grace}}"}""");
        }

        if (idle is not null)
        {
            rows.Add($$"""{"k":"idle","v":"{{idle}}"}""");
        }

        return "[" + string.Join(",", rows) + "]";
    }

    /// <summary>Five minutes to the screen saver and five more to the password is ten minutes.</summary>
    [Fact]
    public void TheTwoDelaysAreAdded() =>
        Assert.Equal(600, MacOsScreenLock.Parse(Rows("1", "300", "300")));

    /// <summary>A password required immediately leaves only the screen-saver delay.</summary>
    [Fact]
    public void AnImmediatePasswordDelayLeavesTheScreenSaverDelay() =>
        Assert.Equal(300, MacOsScreenLock.Parse(Rows("1", "0", "300")));

    /// <summary>Observed "no password needed" is the agent's spelling of never.</summary>
    [Fact]
    public void NoPasswordRequiredIsNever() =>
        Assert.Equal(0, MacOsScreenLock.Parse(Rows("0", "0", "300")));

    /// <summary>A screen saver that never starts is not a reading this can grade.</summary>
    [Fact]
    public void AScreenSaverThatNeverStartsIsNotObserved() =>
        Assert.Null(MacOsScreenLock.Parse(Rows("1", "300", "0")));

    /// <summary>Either half missing is not observed, never a pass on the other half.</summary>
    [Theory]
    [InlineData("1", null, "300")]
    [InlineData("1", "300", null)]
    [InlineData(null, "300", "300")]
    [InlineData("1", "soon", "300")]
    [InlineData("1", "-1", "300")]
    public void AHalfReadingIsNotObserved(string? enabled, string? grace, string? idle) =>
        Assert.Null(MacOsScreenLock.Parse(Rows(enabled, grace, idle)));

    /// <summary>Nothing, junk and the wrong shape are all not observed.</summary>
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("[]")]
    [InlineData("not json")]
    [InlineData("{\"k\":\"enabled\"}")]
    public void UnreadableOutputIsNotObserved(string? output) =>
        Assert.Null(MacOsScreenLock.Parse(output));

    /// <summary>The reading reaches the payload, and a missing one never clears an osquery value.</summary>
    [Fact]
    public void TheReadingIsMergedAndNeverBlanksAnExistingOne()
    {
        AgentReportPayload payload = new(
            DateTimeOffset.UnixEpoch,
            "test",
            null,
            AgentPlatform.MacOs,
            "host",
            null, null, null, null, null, null, null,
            Os: null,
            Encryption: null,
            AntiMalware: null,
            Hardening: new AgentHardeningReading(true, 900, null, null, null),
            Patching: null,
            Accounts: null,
            Capacity: null);

        Assert.Equal(
            600,
            new SupplementalReadings(ScreenLockTimeoutSeconds: 600).MergeInto(payload).Hardening?.ScreenLockTimeoutSeconds);
        Assert.Equal(
            900,
            new SupplementalReadings(TpmPresent: true).MergeInto(payload).Hardening?.ScreenLockTimeoutSeconds);
    }
}
