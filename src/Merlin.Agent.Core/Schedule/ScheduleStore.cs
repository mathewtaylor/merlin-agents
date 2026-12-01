using System.Text;
using Merlin.Agent.Core.Platform;
using Merlin.Agent.Core.Update;

namespace Merlin.Agent.Core.Schedule;

/// <summary>Runs one platform command. The seam every store is tested through.</summary>
/// <param name="fileName">The executable.</param>
/// <param name="arguments">Its arguments, passed individually — never a command line.</param>
/// <returns>What happened.</returns>
public delegate ProcessOutcome ScheduleCommand(string fileName, IReadOnlyList<string> arguments);

/// <summary>Whether a rewrite landed, and if not, why.</summary>
/// <param name="Succeeded">Whether the new definition is now the one the scheduler runs.</param>
/// <param name="Failure">
/// Why it did not, when it did not — a sentence for <c>status</c>. The previous definition is in
/// place either way.
/// </param>
public sealed record ScheduleWriteResult(bool Succeeded, string? Failure)
{
    /// <summary>The write landed.</summary>
    public static ScheduleWriteResult Ok { get; } = new(true, null);

    /// <summary>The write did not land and the previous definition was kept.</summary>
    /// <param name="failure">Why.</param>
    /// <returns>The result.</returns>
    public static ScheduleWriteResult Kept(string failure) => new(false, failure);
}

/// <summary>Where one platform's schedules live, and how one is replaced.</summary>
/// <remarks>
/// <b>Every implementation keeps the previous definition when a rewrite fails.</b> A machine with
/// no schedule collects nothing and reads in the fleet exactly like a laptop in a drawer, which is
/// strictly worse than a machine still on the old cadence.
/// </remarks>
public interface IScheduleStore
{
    /// <summary>How this platform writes its schedules down.</summary>
    ScheduleFormat Format { get; }

    /// <summary>Names a component's schedule the way an operator would look for it.</summary>
    /// <param name="component">The component.</param>
    /// <returns>The name, e.g. <c>merlin-agent.timer</c>.</returns>
    string Describe(AgentComponent component);

    /// <summary>Reads a component's schedule definition.</summary>
    /// <param name="component">The component.</param>
    /// <returns>The definition, or <c>null</c> when none is installed.</returns>
    string? Read(AgentComponent component);

    /// <summary>Replaces a component's schedule definition and makes the scheduler pick it up.</summary>
    /// <param name="component">The component.</param>
    /// <param name="original">The definition as it was read, put back if anything fails.</param>
    /// <param name="updated">The definition to install.</param>
    /// <returns>Whether it landed.</returns>
    ScheduleWriteResult Replace(AgentComponent component, string original, string updated);
}

/// <summary>Atomic replacement of a root-owned definition file.</summary>
internal static class DefinitionFile
{
    /// <summary>
    /// Writes beside the target and renames over it, so the scheduler — or a reboot — never sees a
    /// half-written definition. The same pattern the query-pack refresh uses.
    /// </summary>
    public static void WriteAtomically(string path, string text)
    {
        string directory = Path.GetDirectoryName(path)!;
        string temporary = Path.Combine(directory, "." + Path.GetFileName(path) + ".merlin-new");

        try
        {
            File.WriteAllText(temporary, text, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

            // 0644, as the installer leaves it: launchd refuses a daemon plist that is group- or
            // world-writable, and nothing but root has any business writing either file.
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(
                    temporary,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
            }

            File.Move(temporary, path, overwrite: true);
        }
        finally
        {
            if (File.Exists(temporary))
            {
                File.Delete(temporary);
            }
        }
    }

    /// <summary>The first line of a failed command's output, for a detail sentence.</summary>
    public static string Reason(ProcessOutcome outcome)
    {
        string text = string.IsNullOrWhiteSpace(outcome.StandardError) ? outcome.StandardOutput : outcome.StandardError;
        string line = text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).FirstOrDefault() ?? string.Empty;

        return !outcome.Started ? "it could not be started"
            : !outcome.Exited ? "it did not finish in time"
            : line.Length > 0 ? $"exit {outcome.ExitCode}: {line}"
            : $"exit {outcome.ExitCode}";
    }
}

/// <summary>Linux: <c>merlin-agent.timer</c> and <c>merlin-updater.timer</c>.</summary>
/// <param name="run">Runs <c>systemctl</c>.</param>
/// <param name="unitDirectory">Where the installer writes the units.</param>
public sealed class SystemdScheduleStore(ScheduleCommand run, string unitDirectory = "/etc/systemd/system") : IScheduleStore
{
    /// <inheritdoc />
    public ScheduleFormat Format => ScheduleFormat.SystemdTimer;

    /// <inheritdoc />
    public string Describe(AgentComponent component) => Unit(component);

    /// <inheritdoc />
    public string? Read(AgentComponent component)
    {
        string path = Path.Combine(unitDirectory, Unit(component));

        return File.Exists(path) ? File.ReadAllText(path) : null;
    }

    /// <inheritdoc />
    public ScheduleWriteResult Replace(AgentComponent component, string original, string updated)
    {
        string unit = Unit(component);
        string path = Path.Combine(unitDirectory, unit);

        try
        {
            DefinitionFile.WriteAtomically(path, updated);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return ScheduleWriteResult.Kept($"{unit} could not be written ({exception.Message})");
        }

        ProcessOutcome reload = run("systemctl", ["daemon-reload"]);

        // try-restart, not restart: it re-arms a running timer on the new interval and does NOT
        // start one an administrator deliberately stopped. Restarting merlin-updater.timer from
        // inside merlin-updater.service is safe — the timer is a separate unit, and stopping it does
        // not stop the service it activated.
        ProcessOutcome restart = reload.Succeeded
            ? run("systemctl", ["try-restart", unit])
            : reload;

        if (reload.Succeeded && restart.Succeeded)
        {
            return ScheduleWriteResult.Ok;
        }

        string failure = !reload.Succeeded
            ? $"systemctl daemon-reload failed ({DefinitionFile.Reason(reload)})"
            : $"systemctl try-restart {unit} failed ({DefinitionFile.Reason(restart)})";

        // PUT THE OLD UNIT BACK and make systemd read it again, so what the scheduler runs is what
        // is on disk — the previous cadence, not a half-applied new one.
        try
        {
            DefinitionFile.WriteAtomically(path, original);
            run("systemctl", ["daemon-reload"]);
            run("systemctl", ["try-restart", unit]);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return ScheduleWriteResult.Kept($"{failure}; restoring the previous {unit} also failed ({exception.Message})");
        }

        return ScheduleWriteResult.Kept(failure);
    }

    private static string Unit(AgentComponent component) =>
        component == AgentComponent.Agent ? "merlin-agent.timer" : "merlin-updater.timer";
}

/// <summary>macOS: the two launch daemons in <c>/Library/LaunchDaemons</c>.</summary>
/// <param name="run">Runs <c>launchctl</c>.</param>
/// <param name="daemonDirectory">Where the installer writes the property lists.</param>
/// <param name="bootstrapRetryDelay">
/// The pause between bootstrap attempts. <c>launchctl bootout</c> can return before launchd has
/// finished removing the job, and a bootstrap straight after it then fails with "Input/output
/// error" — a known launchd race, not a real refusal — so a bootstrap is tried three times.
/// </param>
public sealed class LaunchdScheduleStore(
    ScheduleCommand run,
    string daemonDirectory = "/Library/LaunchDaemons",
    TimeSpan? bootstrapRetryDelay = null) : IScheduleStore
{
    private const int BootstrapAttempts = 3;

    private readonly TimeSpan _retryDelay = bootstrapRetryDelay ?? TimeSpan.FromSeconds(1);

    /// <inheritdoc />
    public ScheduleFormat Format => ScheduleFormat.LaunchdPlist;

    /// <inheritdoc />
    public string Describe(AgentComponent component) => Label(component);

    /// <inheritdoc />
    public string? Read(AgentComponent component)
    {
        string path = PlistPath(component);

        return File.Exists(path) ? File.ReadAllText(path) : null;
    }

    /// <inheritdoc />
    /// <remarks>
    /// <b>Bootout STOPS a running instance of the job.</b> That is why a component only ever
    /// rewrites the OTHER one's daemon (see <see cref="ScheduleHealer"/>): the caller holds the
    /// machine lock, so the other component is at most waiting for it, and losing that wait costs
    /// one run. The agent's daemon is RunAtLoad, so bootstrapping it starts a collection, which
    /// waits for the lock this caller is about to release.
    /// </remarks>
    public ScheduleWriteResult Replace(AgentComponent component, string original, string updated)
    {
        string label = Label(component);
        string path = PlistPath(component);

        try
        {
            DefinitionFile.WriteAtomically(path, updated);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return ScheduleWriteResult.Kept($"{label}.plist could not be written ({exception.Message})");
        }

        ProcessOutcome bootstrap = Reload(path);

        if (bootstrap.Succeeded)
        {
            return ScheduleWriteResult.Ok;
        }

        string failure = $"launchctl bootstrap {label} failed ({DefinitionFile.Reason(bootstrap)})";

        // PUT THE OLD PLIST BACK AND LOAD IT. A daemon that was booted out and not bootstrapped is a
        // machine with no schedule until the next reboot.
        try
        {
            DefinitionFile.WriteAtomically(path, original);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return ScheduleWriteResult.Kept($"{failure}; restoring the previous plist also failed ({exception.Message})");
        }

        ProcessOutcome restored = Reload(path);

        return ScheduleWriteResult.Kept(restored.Succeeded
            ? failure
            : $"{failure}; reloading the previous plist also failed ({DefinitionFile.Reason(restored)}) — it is on disk and loads at the next boot");
    }

    private ProcessOutcome Reload(string path)
    {
        // The installer's own pair, in the installer's own form. Bootout fails harmlessly when the
        // job is not loaded, exactly as the installer's `|| true` allows.
        run("launchctl", ["bootout", "system", path]);

        ProcessOutcome outcome = run("launchctl", ["bootstrap", "system", path]);

        for (int attempt = 1; attempt < BootstrapAttempts && !outcome.Succeeded; attempt++)
        {
            if (_retryDelay > TimeSpan.Zero)
            {
                Thread.Sleep(_retryDelay);
            }

            outcome = run("launchctl", ["bootstrap", "system", path]);
        }

        return outcome;
    }

    private string PlistPath(AgentComponent component) =>
        Path.Combine(daemonDirectory, Label(component) + ".plist");

    private static string Label(AgentComponent component) =>
        component == AgentComponent.Agent ? "com.merlinassure.agent" : "com.merlinassure.updater";
}

/// <summary>Windows: the Task Scheduler tasks <c>Merlin Agent</c> and <c>Merlin Updater</c>.</summary>
/// <param name="run">Runs <c>schtasks</c>.</param>
/// <param name="stagingDirectory">
/// Where the rewritten task XML is written before it is registered. <b>The install's own staging
/// directory, never %TEMP%</b>: the XML names the executable a SYSTEM task will run, so a file any
/// user could write between this process writing it and Task Scheduler reading it is a privilege
/// escalation. The staging directory is exactly as protected as the binaries — see
/// <see cref="InstallLayout.StagingDirectory"/>.
/// </param>
public sealed class TaskSchedulerScheduleStore(ScheduleCommand run, string stagingDirectory) : IScheduleStore
{
    /// <inheritdoc />
    public ScheduleFormat Format => ScheduleFormat.TaskSchedulerXml;

    /// <inheritdoc />
    public string Describe(AgentComponent component) => $"the scheduled task '{TaskName(component)}'";

    /// <inheritdoc />
    public string? Read(AgentComponent component)
    {
        ProcessOutcome query = run("schtasks", ["/Query", "/TN", TaskName(component), "/XML"]);

        return query.Succeeded && query.StandardOutput.Contains("<Task", StringComparison.Ordinal)
            ? query.StandardOutput
            : null;
    }

    /// <inheritdoc />
    /// <remarks>
    /// <b>Registration is transactional.</b> <c>schtasks /Create /F</c> validates the XML before it
    /// replaces anything, so a refused definition leaves the registered task as it was. That is
    /// checked rather than trusted: if the task is gone afterwards, the original is registered again.
    /// Re-registering a task does not stop an instance that is already running, so the updater's
    /// own task could be rewritten from inside it — but each component rewrites only the other's.
    /// </remarks>
    public ScheduleWriteResult Replace(AgentComponent component, string original, string updated)
    {
        string name = TaskName(component);
        ProcessOutcome created;

        try
        {
            created = Register(name, updated);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return ScheduleWriteResult.Kept($"the task XML could not be staged ({exception.Message})");
        }

        if (created.Succeeded)
        {
            return ScheduleWriteResult.Ok;
        }

        string failure = $"schtasks /Create '{name}' failed ({DefinitionFile.Reason(created)})";

        if (Read(component) is not null)
        {
            return ScheduleWriteResult.Kept(failure);
        }

        try
        {
            ProcessOutcome restored = Register(name, original);

            return ScheduleWriteResult.Kept(restored.Succeeded
                ? $"{failure}; the task had gone and was registered again as it was"
                : $"{failure}; the task had gone and re-registering it also failed ({DefinitionFile.Reason(restored)})");
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return ScheduleWriteResult.Kept($"{failure}; the task had gone and could not be restaged ({exception.Message})");
        }
    }

    private ProcessOutcome Register(string name, string xml)
    {
        Directory.CreateDirectory(stagingDirectory);

        string path = Path.Combine(stagingDirectory, "schedule-" + Guid.NewGuid().ToString("N") + ".xml");

        try
        {
            // UTF-16 with a BOM, matching the declaration Task Scheduler's own export carries.
            File.WriteAllText(path, xml, Encoding.Unicode);

            return run("schtasks", ["/Create", "/TN", name, "/XML", path, "/F"]);
        }
        finally
        {
            File.Delete(path);
        }
    }

    private static string TaskName(AgentComponent component) =>
        component == AgentComponent.Agent ? "Merlin Agent" : "Merlin Updater";
}
