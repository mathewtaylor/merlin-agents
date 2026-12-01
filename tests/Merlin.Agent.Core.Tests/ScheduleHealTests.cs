using Merlin.Agent.Core.Contracts;
using Merlin.Agent.Core.Platform;
using Merlin.Agent.Core.Schedule;
using Merlin.Agent.Core.State;
using Merlin.Agent.Core.Update;
using Xunit;

namespace Merlin.Agent.Core.Tests;

/// <summary>
/// Moving an installed machine's schedules onto the hourly cadence without a reinstall.
/// </summary>
/// <remarks>
/// <b>The fixtures are what Merlin's installer writes</b> (<c>AgentInstallScriptEndpoint</c>), at
/// the six-hourly cadence every machine installed before 0.6.2 carries. Every rewrite must change
/// the repeat interval and NOTHING else, and every failure must leave the previous schedule in
/// place — a machine with no schedule reads in the fleet like a laptop in a drawer.
/// </remarks>
public sealed class ScheduleHealTests
{
    private static readonly TimeSpan _hourly = TimeSpan.FromHours(1);

    private static readonly DateTimeOffset _now = new(2026, 12, 1, 9, 0, 0, TimeSpan.Zero);

    // ------------------------------------------------------------ the pure comparison

    [Fact]
    public void ASixHourlySystemdTimerIsMovedToHourlyAndNothingElseChanges()
    {
        string timer = SystemdUpdaterTimer("21600s");

        ScheduleRetarget result = ScheduleDefinition.Retarget(ScheduleFormat.SystemdTimer, timer, _hourly);

        Assert.Equal(ScheduleShape.Retargeted, result.Shape);
        Assert.Equal(TimeSpan.FromHours(6), result.Current);
        Assert.Equal(SystemdUpdaterTimer("3600s"), result.Text);

        // The boot and proving-run bounds are the installer's and are kept exactly.
        Assert.Contains("OnBootSec=30min", result.Text, StringComparison.Ordinal);
        Assert.Contains("OnActiveSec=15min", result.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void AnHourlySystemdTimerMatchesHoweverItIsSpelled()
    {
        foreach (string spelling in new[] { "3600s", "3600", "1h", "60min", "60 min", "1 hour" })
        {
            ScheduleRetarget result = ScheduleDefinition.Retarget(
                ScheduleFormat.SystemdTimer, SystemdUpdaterTimer(spelling), _hourly);

            Assert.Equal(ScheduleShape.Matches, result.Shape);
            Assert.Equal(SystemdUpdaterTimer(spelling), result.Text);
        }
    }

    [Theory]
    [InlineData("21600s", 21600)]
    [InlineData("6h", 21600)]
    [InlineData("1h 30min", 5400)]
    [InlineData("90", 90)]
    [InlineData("2d", 172800)]
    public void SystemdSpansAreRead(string value, int seconds) =>
        Assert.Equal(TimeSpan.FromSeconds(seconds), ScheduleDefinition.ParseSystemdSpan(value));

    [Theory]
    [InlineData("")]
    [InlineData("soon")]
    [InlineData("6 fortnights")]
    [InlineData("6h, 2h")]
    public void AnUnreadableSystemdSpanIsNotTrusted(string value) =>
        Assert.Null(ScheduleDefinition.ParseSystemdSpan(value));

    [Fact]
    public void AnUnreadableSystemdIntervalIsRewrittenToTheCanonicalSpelling()
    {
        ScheduleRetarget result = ScheduleDefinition.Retarget(
            ScheduleFormat.SystemdTimer, SystemdUpdaterTimer("whenever"), _hourly);

        Assert.Equal(ScheduleShape.Retargeted, result.Shape);
        Assert.Null(result.Current);
        Assert.Equal(SystemdUpdaterTimer("3600s"), result.Text);
    }

    [Fact]
    public void ASystemdTimerWithoutExactlyOneRepeatIsLeftAlone()
    {
        string none = SystemdUpdaterTimer("21600s").Replace("OnUnitActiveSec=21600s\n", string.Empty, StringComparison.Ordinal);
        string two = SystemdUpdaterTimer("21600s").Replace("OnUnitActiveSec=21600s\n", "OnUnitActiveSec=21600s\nOnUnitActiveSec=7200s\n", StringComparison.Ordinal);

        Assert.Equal(ScheduleShape.Unrecognised, ScheduleDefinition.Retarget(ScheduleFormat.SystemdTimer, none, _hourly).Shape);
        Assert.Equal(ScheduleShape.Unrecognised, ScheduleDefinition.Retarget(ScheduleFormat.SystemdTimer, two, _hourly).Shape);
    }

    [Fact]
    public void ASixHourlyLaunchDaemonIsMovedToHourlyAndNothingElseChanges()
    {
        ScheduleRetarget result = ScheduleDefinition.Retarget(
            ScheduleFormat.LaunchdPlist, AgentPlist(21600), _hourly);

        Assert.Equal(ScheduleShape.Retargeted, result.Shape);
        Assert.Equal(TimeSpan.FromHours(6), result.Current);
        Assert.Equal(AgentPlist(3600), result.Text);
    }

    [Fact]
    public void AnHourlyLaunchDaemonMatches()
    {
        ScheduleRetarget result = ScheduleDefinition.Retarget(
            ScheduleFormat.LaunchdPlist, AgentPlist(3600), _hourly);

        Assert.Equal(ScheduleShape.Matches, result.Shape);
    }

    [Fact]
    public void ALaunchDaemonWithNoStartIntervalIsLeftAlone()
    {
        string calendar = AgentPlist(21600).Replace(
            "<key>StartInterval</key><integer>21600</integer>",
            "<key>StartCalendarInterval</key><dict><key>Hour</key><integer>3</integer></dict>",
            StringComparison.Ordinal);

        Assert.Equal(
            ScheduleShape.Unrecognised,
            ScheduleDefinition.Retarget(ScheduleFormat.LaunchdPlist, calendar, _hourly).Shape);
    }

    [Fact]
    public void ASixHourlyTaskIsMovedToHourlyAndItsOtherTriggersAreKept()
    {
        ScheduleRetarget result = ScheduleDefinition.Retarget(
            ScheduleFormat.TaskSchedulerXml, AgentTaskXml("PT6H"), _hourly);

        Assert.Equal(ScheduleShape.Retargeted, result.Shape);
        Assert.Equal(TimeSpan.FromHours(6), result.Current);
        Assert.Contains("<Interval>PT1H</Interval>", result.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("PT6H", result.Text, StringComparison.Ordinal);

        // The boot trigger, its delay, the random delay, the principal and the action survive.
        Assert.Contains("<BootTrigger>", result.Text, StringComparison.Ordinal);
        Assert.Contains("<Delay>PT5M</Delay>", result.Text, StringComparison.Ordinal);
        Assert.Contains("<RandomDelay>PT15M</RandomDelay>", result.Text, StringComparison.Ordinal);
        Assert.Contains("<UserId>S-1-5-18</UserId>", result.Text, StringComparison.Ordinal);
        Assert.Contains(@"<Command>C:\Program Files\Merlin Agent\merlin-agent.exe</Command>", result.Text, StringComparison.Ordinal);
        Assert.StartsWith("<?xml version=\"1.0\" encoding=\"UTF-16\"?>", result.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void AnHourlyTaskMatches() =>
        Assert.Equal(
            ScheduleShape.Matches,
            ScheduleDefinition.Retarget(ScheduleFormat.TaskSchedulerXml, AgentTaskXml("PT1H"), _hourly).Shape);

    [Fact]
    public void ATaskThatIsNotTheInstallersShapeIsLeftAlone()
    {
        string twoRepeats = AgentTaskXml("PT6H").Replace(
            "<BootTrigger>",
            "<BootTrigger><Repetition><Interval>PT2H</Interval></Repetition>",
            StringComparison.Ordinal);

        Assert.Equal(ScheduleShape.Unrecognised, ScheduleDefinition.Retarget(ScheduleFormat.TaskSchedulerXml, twoRepeats, _hourly).Shape);
        Assert.Equal(ScheduleShape.Unrecognised, ScheduleDefinition.Retarget(ScheduleFormat.TaskSchedulerXml, "not xml", _hourly).Shape);
    }

    // ------------------------------------------------------------ systemd, end to end on files

    [Fact]
    public void ASystemdHealRewritesReloadsAndRestartsTheTimer()
    {
        using TempDirectory units = new();
        string path = units.Write("merlin-agent.timer", SystemdUpdaterTimer("21600s"));
        CommandLog commands = new();

        ScheduleHealResult result = new ScheduleHealer(new SystemdScheduleStore(commands.Run, units.Path))
            .Heal(AgentComponent.Agent);

        Assert.Equal(ScheduleHealStatus.Rewritten, result.Status);
        Assert.Equal(SystemdUpdaterTimer("3600s"), File.ReadAllText(path));
        Assert.Equal(["systemctl daemon-reload", "systemctl try-restart merlin-agent.timer"], commands.Calls);
        Assert.Equal("The schedule for merlin-agent.timer was moved from every 6 hours to every hour.", result.Detail);
        Assert.Single(Directory.GetFiles(units.Path));
    }

    [Fact]
    public void ASecondHealWritesNothingAndRunsNothing()
    {
        using TempDirectory units = new();
        units.Write("merlin-updater.timer", SystemdUpdaterTimer("21600s"));
        CommandLog commands = new();
        ScheduleHealer healer = new(new SystemdScheduleStore(commands.Run, units.Path));

        healer.Heal(AgentComponent.Updater);
        commands.Calls.Clear();

        ScheduleHealResult again = healer.Heal(AgentComponent.Updater);

        Assert.Equal(ScheduleHealStatus.Matches, again.Status);
        Assert.Null(again.Detail);
        Assert.Empty(commands.Calls);
    }

    [Fact]
    public void AFailedSystemdReloadKeepsTheOldTimer()
    {
        using TempDirectory units = new();
        string original = SystemdUpdaterTimer("21600s");
        string path = units.Write("merlin-updater.timer", original);
        CommandLog commands = new(failing: "systemctl daemon-reload", times: 1);

        ScheduleHealResult result = new ScheduleHealer(new SystemdScheduleStore(commands.Run, units.Path))
            .Heal(AgentComponent.Updater);

        Assert.Equal(ScheduleHealStatus.Failed, result.Status);
        Assert.Equal(original, File.ReadAllText(path));
        Assert.Contains("still runs every 6 hours", result.Detail, StringComparison.Ordinal);
        Assert.Contains("daemon-reload failed", result.Detail, StringComparison.Ordinal);

        // systemd was made to read the restored unit again.
        Assert.Equal(
            ["systemctl daemon-reload", "systemctl daemon-reload", "systemctl try-restart merlin-updater.timer"],
            commands.Calls);
    }

    [Fact]
    public void AFailedSystemdRestartKeepsTheOldTimer()
    {
        using TempDirectory units = new();
        string original = SystemdUpdaterTimer("21600s");
        string path = units.Write("merlin-agent.timer", original);
        CommandLog commands = new(failing: "systemctl try-restart merlin-agent.timer", times: 1);

        ScheduleHealResult result = new ScheduleHealer(new SystemdScheduleStore(commands.Run, units.Path))
            .Heal(AgentComponent.Agent);

        Assert.Equal(ScheduleHealStatus.Failed, result.Status);
        Assert.Equal(original, File.ReadAllText(path));
    }

    [Fact]
    public void NoInstalledScheduleIsNeitherCreatedNorReported()
    {
        using TempDirectory units = new();
        CommandLog commands = new();

        ScheduleHealResult result = new ScheduleHealer(new SystemdScheduleStore(commands.Run, units.Path))
            .Heal(AgentComponent.Updater);

        Assert.Equal(ScheduleHealStatus.Absent, result.Status);
        Assert.Null(result.Detail);
        Assert.Empty(commands.Calls);
        Assert.Empty(Directory.GetFiles(units.Path));
    }

    // ------------------------------------------------------------ launchd

    [Fact]
    public void ALaunchdHealRewritesThenBootsOutAndBootstrapsTheDaemon()
    {
        using TempDirectory daemons = new();
        string path = daemons.Write("com.merlinassure.agent.plist", AgentPlist(21600));
        CommandLog commands = new();

        ScheduleHealResult result = new ScheduleHealer(new LaunchdScheduleStore(commands.Run, daemons.Path, TimeSpan.Zero))
            .Heal(AgentComponent.Agent);

        Assert.Equal(ScheduleHealStatus.Rewritten, result.Status);
        Assert.Equal(AgentPlist(3600), File.ReadAllText(path));
        Assert.Equal(
            [$"launchctl bootout system {path}", $"launchctl bootstrap system {path}"],
            commands.Calls);

        if (!OperatingSystem.IsWindows())
        {
            // launchd refuses a group- or world-writable daemon plist.
            Assert.Equal(
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead,
                File.GetUnixFileMode(path));
        }
    }

    [Fact]
    public void ABootstrapThatLosesTheBootoutRaceIsRetried()
    {
        using TempDirectory daemons = new();
        string path = daemons.Write("com.merlinassure.updater.plist", AgentPlist(21600));
        CommandLog commands = new(failing: $"launchctl bootstrap system {path}", times: 1);

        ScheduleHealResult result = new ScheduleHealer(new LaunchdScheduleStore(commands.Run, daemons.Path, TimeSpan.Zero))
            .Heal(AgentComponent.Updater);

        Assert.Equal(ScheduleHealStatus.Rewritten, result.Status);
        Assert.Equal(AgentPlist(3600), File.ReadAllText(path));
    }

    [Fact]
    public void AFailedBootstrapPutsTheOldDaemonBackAndLoadsIt()
    {
        using TempDirectory daemons = new();
        string original = AgentPlist(21600);
        string path = daemons.Write("com.merlinassure.agent.plist", original);

        // All three attempts at the new plist fail; the restore then loads.
        CommandLog commands = new(failing: $"launchctl bootstrap system {path}", times: 3);

        ScheduleHealResult result = new ScheduleHealer(new LaunchdScheduleStore(commands.Run, daemons.Path, TimeSpan.Zero))
            .Heal(AgentComponent.Agent);

        Assert.Equal(ScheduleHealStatus.Failed, result.Status);
        Assert.Equal(original, File.ReadAllText(path));
        Assert.Equal($"launchctl bootstrap system {path}", commands.Calls[^1]);
        Assert.Contains("still runs every 6 hours", result.Detail, StringComparison.Ordinal);
        Assert.DoesNotContain("also failed", result.Detail, StringComparison.Ordinal);
    }

    // ------------------------------------------------------------ Task Scheduler

    [Fact]
    public void ATaskSchedulerHealRegistersTheRewrittenXmlFromTheStagingDirectory()
    {
        using TempDirectory staging = new();
        FakeTaskScheduler tasks = new(AgentTaskXml("PT6H"));

        ScheduleHealResult result = new ScheduleHealer(new TaskSchedulerScheduleStore(tasks.Run, staging.Path))
            .Heal(AgentComponent.Agent);

        Assert.Equal(ScheduleHealStatus.Rewritten, result.Status);
        Assert.Contains("<Interval>PT1H</Interval>", tasks.Registered, StringComparison.Ordinal);
        Assert.StartsWith(staging.Path, tasks.RegisteredFrom, StringComparison.Ordinal);
        Assert.Equal("Merlin Agent", tasks.RegisteredName);

        // The staged file never outlives the registration.
        Assert.Empty(Directory.GetFiles(staging.Path));
    }

    [Fact]
    public void ARefusedTaskRegistrationKeepsTheTaskAsItWas()
    {
        using TempDirectory staging = new();
        FakeTaskScheduler tasks = new(AgentTaskXml("PT6H")) { RefuseCreate = 1 };

        ScheduleHealResult result = new ScheduleHealer(new TaskSchedulerScheduleStore(tasks.Run, staging.Path))
            .Heal(AgentComponent.Updater);

        Assert.Equal(ScheduleHealStatus.Failed, result.Status);
        Assert.Contains("PT6H", tasks.Current, StringComparison.Ordinal);
        Assert.Equal(1, tasks.CreateAttempts);
        Assert.Contains("still runs every 6 hours", result.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public void ATaskLostByAFailedRegistrationIsRegisteredAgainAsItWas()
    {
        using TempDirectory staging = new();
        FakeTaskScheduler tasks = new(AgentTaskXml("PT6H")) { RefuseCreate = 1, LoseTaskOnRefusal = true };

        ScheduleHealResult result = new ScheduleHealer(new TaskSchedulerScheduleStore(tasks.Run, staging.Path))
            .Heal(AgentComponent.Agent);

        Assert.Equal(ScheduleHealStatus.Failed, result.Status);
        Assert.NotNull(tasks.Current);
        Assert.Contains("PT6H", tasks.Current, StringComparison.Ordinal);
        Assert.Contains("registered again as it was", result.Detail, StringComparison.Ordinal);
    }

    // ------------------------------------------------------------ inside the update turn

    [Fact]
    public async Task TheUpdaterHealsTheAgentsScheduleAndRecordsIt()
    {
        using UpdateTestKit kit = new();
        kit.PlaceComponent(AgentComponent.Agent, "agent");
        RecordingStore schedules = new();
        AgentStateData? saved = Enrolled();

        UpdateTurn turn = Turn(kit, AgentComponent.Updater, () => saved, s => saved = s, schedules);

        UpdateTurnResult result = await turn.RunAsync();

        Assert.Equal(UpdateTurnStatus.Completed, result.Status);
        Assert.Equal([AgentComponent.Agent], schedules.Read);
        Assert.Equal("The schedule for agent-schedule was moved from every 6 hours to every hour.", saved!.LastScheduleDetail);
        Assert.Equal(_now, saved.LastScheduleAt);
    }

    [Fact]
    public async Task TheAgentHealsTheUpdatersScheduleNeverItsOwn()
    {
        using UpdateTestKit kit = new();
        kit.PlaceComponent(AgentComponent.Agent, "agent");
        RecordingStore schedules = new();
        AgentStateData? saved = Enrolled();

        await Turn(kit, AgentComponent.Agent, () => saved, s => saved = s, schedules).RunAsync();

        Assert.Equal([AgentComponent.Updater], schedules.Read);
    }

    [Fact]
    public async Task AHealThatThrowsCostsADetailLineAndNotTheUpdateTurn()
    {
        using UpdateTestKit kit = new();
        kit.PlaceComponent(AgentComponent.Agent, "agent");
        RecordingStore schedules = new() { Throw = true };
        AgentStateData? saved = Enrolled();

        UpdateTurnResult result = await Turn(kit, AgentComponent.Updater, () => saved, s => saved = s, schedules).RunAsync();

        Assert.Equal(UpdateTurnStatus.Completed, result.Status);
        Assert.Null(result.Fault);
        Assert.Contains("was not checked", saved!.LastScheduleDetail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ARunRefusedAsTooSoonTouchesNoSchedule()
    {
        using UpdateTestKit kit = new();
        kit.PlaceComponent(AgentComponent.Agent, "agent");
        RecordingStore schedules = new();
        AgentStateData? saved = Enrolled() with { LastUpdaterRunAt = _now.AddMinutes(-10) };

        UpdateTurnResult result = await Turn(
            kit, AgentComponent.Updater, () => saved, s => saved = s, schedules, TimeSpan.FromMinutes(45)).RunAsync();

        Assert.Equal(UpdateTurnStatus.TooSoon, result.Status);
        Assert.Empty(schedules.Read);
    }

    // ------------------------------------------------------------ fixtures

    /// <summary>The updater's timer exactly as the installer writes it, with the comments elided.</summary>
    private static string SystemdUpdaterTimer(string interval) =>
        "[Unit]\n"
        + "Description=Merlin Agent self-update check\n"
        + "\n"
        + "[Timer]\n"
        + "OnBootSec=30min\n"
        + "\n"
        + "# The proving run.\n"
        + "OnActiveSec=15min\n"
        + $"OnUnitActiveSec={interval}\n"
        + "RandomizedDelaySec=30min\n"
        + "Persistent=true\n"
        + "\n"
        + "[Install]\n"
        + "WantedBy=timers.target\n";

    private static string AgentPlist(int seconds) => $"""
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
            <key>Label</key><string>com.merlinassure.agent</string>
            <key>ProgramArguments</key>
            <array>
                <string>/usr/local/merlin-agent/merlin-agent</string>
                <string>collect</string>
            </array>
            <key>StartInterval</key><integer>{seconds}</integer>
            <key>RunAtLoad</key><true/>
            <key>AbandonProcessGroup</key><true/>
        </dict>
        </plist>

        """;

    /// <summary>What <c>schtasks /Query /TN "Merlin Agent" /XML</c> exports for the installer's task.</summary>
    private static string AgentTaskXml(string interval) => $"""
        <?xml version="1.0" encoding="UTF-16"?>
        <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
          <RegistrationInfo>
            <URI>\Merlin Agent</URI>
          </RegistrationInfo>
          <Triggers>
            <BootTrigger>
              <Enabled>true</Enabled>
              <Delay>PT5M</Delay>
            </BootTrigger>
            <TimeTrigger>
              <Repetition>
                <Interval>{interval}</Interval>
                <StopAtDurationEnd>false</StopAtDurationEnd>
              </Repetition>
              <StartBoundary>2026-06-01T10:00:00+08:00</StartBoundary>
              <Enabled>true</Enabled>
              <RandomDelay>PT15M</RandomDelay>
            </TimeTrigger>
          </Triggers>
          <Principals>
            <Principal id="Author">
              <UserId>S-1-5-18</UserId>
              <RunLevel>HighestAvailable</RunLevel>
            </Principal>
          </Principals>
          <Settings>
            <StartWhenAvailable>true</StartWhenAvailable>
            <ExecutionTimeLimit>PT10M</ExecutionTimeLimit>
          </Settings>
          <Actions Context="Author">
            <Exec>
              <Command>C:\Program Files\Merlin Agent\merlin-agent.exe</Command>
              <Arguments>collect</Arguments>
            </Exec>
          </Actions>
        </Task>
        """;

    private static AgentStateData Enrolled() => new(
        "https://isms.example.com",
        Guid.NewGuid(),
        "DEV-001",
        _now.AddDays(-30),
        ClockOffsetSeconds: 0,
        LastReportAt: _now.AddHours(-1),
        LastReportJson: null);

    private static UpdateTurn Turn(
        UpdateTestKit kit,
        AgentComponent self,
        Func<AgentStateData?> read,
        Action<AgentStateData> write,
        IScheduleStore schedules,
        TimeSpan? minimumInterval = null) =>
        new(
            self,
            kit.Layout,
            () => new NothingSession(),
            swapLog: _ => { },
            decisionLog: _ => { },
            minimumInterval: minimumInterval,
            clock: () => _now,
            readState: read,
            writeState: write,
            acquireLock: () => new MachineLockAttempt(new NoLock(), false),
            transport: () => UpdateTestKit.Serving([]),
            probe: UpdateTestKit.ProbeReporting(AgentVersionInfo.Current),
            scheduleHealer: new ScheduleHealer(schedules));

    private static ProcessOutcome Ok(string output = "") => new(true, true, 0, output, string.Empty, true);

    private static ProcessOutcome Refused(string error) => new(true, true, 1, string.Empty, error, true);

    /// <summary>Records every command and fails a named one a set number of times.</summary>
    private sealed class CommandLog(string? failing = null, int times = 0)
    {
        private int _remaining = times;

        public List<string> Calls { get; } = [];

        public ProcessOutcome Run(string fileName, IReadOnlyList<string> arguments)
        {
            string call = $"{fileName} {string.Join(' ', arguments)}";
            Calls.Add(call);

            if (call == failing && _remaining > 0)
            {
                _remaining--;
                return Refused("Bootstrap failed: 5: Input/output error");
            }

            return Ok();
        }
    }

    /// <summary>Task Scheduler, as far as <c>schtasks</c> lets the store see it.</summary>
    private sealed class FakeTaskScheduler(string initial)
    {
        public string? Current { get; private set; } = initial;

        public int RefuseCreate { get; init; }

        public bool LoseTaskOnRefusal { get; init; }

        public int CreateAttempts { get; private set; }

        public string? Registered { get; private set; }

        public string? RegisteredFrom { get; private set; }

        public string? RegisteredName { get; private set; }

        public ProcessOutcome Run(string fileName, IReadOnlyList<string> arguments)
        {
            Assert.Equal("schtasks", fileName);

            if (arguments[0] == "/Query")
            {
                return Current is null ? Refused("ERROR: The system cannot find the file specified.") : Ok(Current);
            }

            Assert.Equal("/Create", arguments[0]);
            CreateAttempts++;

            if (CreateAttempts <= RefuseCreate)
            {
                if (LoseTaskOnRefusal)
                {
                    Current = null;
                }

                return Refused("ERROR: The task XML contains a value which is incorrectly formatted or out of range.");
            }

            RegisteredName = arguments[2];
            RegisteredFrom = arguments[4];
            Registered = File.ReadAllText(RegisteredFrom);
            Current = Registered;

            return Ok("SUCCESS: The scheduled task has successfully been created.");
        }
    }

    /// <summary>A store whose every schedule is six-hourly and whose every rewrite lands.</summary>
    private sealed class RecordingStore : IScheduleStore
    {
        public bool Throw { get; init; }

        public List<AgentComponent> Read { get; } = [];

        public ScheduleFormat Format => ScheduleFormat.LaunchdPlist;

        public string Describe(AgentComponent component) =>
            component == AgentComponent.Agent ? "agent-schedule" : "updater-schedule";

        string? IScheduleStore.Read(AgentComponent component)
        {
            Read.Add(component);

            return Throw
                ? throw new IOException("the disk went away")
                : "<key>StartInterval</key><integer>21600</integer>";
        }

        public ScheduleWriteResult Replace(AgentComponent component, string original, string updated) =>
            ScheduleWriteResult.Ok;
    }

    private sealed class NothingSession : IUpdateSession
    {
        public Task<AgentStateData?> WorkAsync(AgentStateData state, CancellationToken cancellationToken) =>
            Task.FromResult<AgentStateData?>(null);

        public Task<UpdateCheck> CheckAsync(AgentStateData state, DateTimeOffset now, CancellationToken cancellationToken) =>
            Task.FromResult(new UpdateCheck(UpdateCheckStatus.NothingToDo, null, "nothing to do", 0));

        public void Dispose()
        {
            // Nothing held.
        }
    }

    private sealed class NoLock : IDisposable
    {
        public void Dispose()
        {
            // Nothing held.
        }
    }

    private sealed class TempDirectory : IDisposable
    {
        public TempDirectory()
        {
            Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "merlin-schedule-tests", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(Path);
        }

        public string Path { get; }

        public string Write(string name, string text)
        {
            string path = System.IO.Path.Combine(Path, name);
            File.WriteAllText(path, text);
            return path;
        }

        public void Dispose() => Directory.Delete(Path, recursive: true);
    }
}
