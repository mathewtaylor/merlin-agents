using Merlin.Agent.Core.Platform;
using Merlin.Agent.Core.Update;

namespace Merlin.Agent.Core.Schedule;

/// <summary>What one heal did.</summary>
public enum ScheduleHealStatus
{
    /// <summary>No schedule is installed for the component. Nothing is created.</summary>
    Absent,

    /// <summary>The schedule already repeats at the target cadence. Nothing was written.</summary>
    Matches,

    /// <summary>The definition is not one this code recognises, and was left alone.</summary>
    Unrecognised,

    /// <summary>The schedule was moved to the target cadence.</summary>
    Rewritten,

    /// <summary>The rewrite failed and the previous schedule was kept.</summary>
    Failed,
}

/// <summary>What one heal did, and the sentence worth recording about it.</summary>
/// <param name="Status">What happened.</param>
/// <param name="Detail">
/// A sentence for <c>status</c>, or <c>null</c> when nothing happened that is worth one.
/// </param>
public sealed record ScheduleHealResult(ScheduleHealStatus Status, string? Detail);

/// <summary>
/// Moves an installed schedule onto the cadence this release runs at, without a reinstall.
/// </summary>
/// <remarks>
/// <para>
/// <b>Why this exists.</b> The schedules are written by Merlin's installer, and nothing on the
/// machine ever rewrote them — so a cadence change reached a machine only when somebody reinstalled
/// it. Every update turn now compares the OTHER component's schedule against
/// <see cref="Cadence"/> and rewrites its repeat interval when they differ.
/// </para>
/// <para>
/// <b>Each component heals the OTHER one's schedule, never its own — the same rule as the
/// binaries.</b> On macOS it is not a style choice: making launchd re-read a daemon means
/// <c>launchctl bootout</c>, which stops the job's running instance — so a component rewriting its
/// own daemon kills itself between the bootout and the bootstrap, and leaves the machine without
/// that schedule until the next reboot. Applying the rule on every platform keeps one shape: the
/// updater moves the agent's schedule, the agent moves the updater's.
/// </para>
/// <para>
/// <b>Idempotent, held under the machine lock, and never leaves a machine unscheduled.</b> A
/// schedule already on the cadence is not written at all. The caller —
/// <see cref="UpdateTurn"/> — holds the machine lock, so the other component is not mid-run.
/// A failed rewrite keeps the previous definition (see <see cref="IScheduleStore"/>) and the
/// failure is recorded as a detail line rather than thrown.
/// </para>
/// </remarks>
/// <param name="store">This platform's schedules.</param>
/// <param name="cadence">The interval both schedules should repeat at.</param>
public sealed class ScheduleHealer(IScheduleStore store, TimeSpan? cadence = null)
{
    /// <summary>
    /// How often both components run: every hour.
    /// </summary>
    /// <remarks>
    /// <b>Hourly since 0.6.2; six-hourly before.</b> A version released in Merlin waited for the
    /// next check-in, and six hours of nothing after pressing Release read as a broken rollout.
    /// Merlin's installer writes this same value; this is what moves machines installed before it did.
    /// </remarks>
    public static readonly TimeSpan Cadence = TimeSpan.FromHours(1);

    private readonly TimeSpan _cadence = cadence ?? Cadence;

    /// <summary>The healer for the machine this process runs on, or <c>null</c> where there is none.</summary>
    /// <param name="layout">The install, whose staging directory Windows writes task XML into.</param>
    /// <returns>The healer.</returns>
    public static ScheduleHealer? ForThisMachine(InstallLayout layout)
    {
        ArgumentNullException.ThrowIfNull(layout);

        static ProcessOutcome Run(string fileName, IReadOnlyList<string> arguments) =>
            ProcessRunner.Run(fileName, arguments, TimeSpan.FromSeconds(30));

        IScheduleStore? store = AgentPlatformInfo.Current switch
        {
            AgentOs.Windows => new TaskSchedulerScheduleStore(Run, layout.StagingDirectory),
            AgentOs.MacOs => new LaunchdScheduleStore(Run),
            AgentOs.Linux => new SystemdScheduleStore(Run),
            _ => null,
        };

        return store is null ? null : new ScheduleHealer(store);
    }

    /// <summary>Moves one component's schedule onto the cadence, if it is not already on it.</summary>
    /// <param name="component">The component whose schedule to check — never the caller's own.</param>
    /// <returns>What happened.</returns>
    public ScheduleHealResult Heal(AgentComponent component)
    {
        string name = store.Describe(component);
        string? original = store.Read(component);

        if (original is null)
        {
            return new ScheduleHealResult(ScheduleHealStatus.Absent, null);
        }

        ScheduleRetarget retarget = ScheduleDefinition.Retarget(store.Format, original, _cadence);
        string target = ScheduleDefinition.Describe(_cadence);

        switch (retarget.Shape)
        {
            case ScheduleShape.Matches:
                return new ScheduleHealResult(ScheduleHealStatus.Matches, null);

            case ScheduleShape.Unrecognised:
                return new ScheduleHealResult(
                    ScheduleHealStatus.Unrecognised,
                    $"The schedule for {name} is not in the shape Merlin's installer writes, so it "
                    + $"was left as it is rather than moved to {target}.");
        }

        string from = ScheduleDefinition.Describe(retarget.Current);
        ScheduleWriteResult written = store.Replace(component, original, retarget.Text);

        return written.Succeeded
            ? new ScheduleHealResult(
                ScheduleHealStatus.Rewritten,
                $"The schedule for {name} was moved from {from} to {target}.")
            : new ScheduleHealResult(
                ScheduleHealStatus.Failed,
                $"The schedule for {name} could not be moved to {target}, so it still runs "
                + $"{from}: {written.Failure}.");
    }
}
