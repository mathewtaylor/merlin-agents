using System.Globalization;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

namespace Merlin.Agent.Core.Schedule;

/// <summary>The three ways a schedule is written down, one per platform.</summary>
public enum ScheduleFormat
{
    /// <summary>A Windows Task Scheduler task, as <c>schtasks /Query /XML</c> exports it.</summary>
    TaskSchedulerXml,

    /// <summary>A launchd property list in <c>/Library/LaunchDaemons</c>.</summary>
    LaunchdPlist,

    /// <summary>A systemd <c>.timer</c> unit in <c>/etc/systemd/system</c>.</summary>
    SystemdTimer,
}

/// <summary>What comparing a schedule against the target cadence found.</summary>
public enum ScheduleShape
{
    /// <summary>The schedule already repeats at the target cadence. Nothing is written.</summary>
    Matches,

    /// <summary>The schedule repeats at some other cadence; <see cref="ScheduleRetarget.Text"/> is the fix.</summary>
    Retargeted,

    /// <summary>
    /// The definition does not carry exactly one repeat interval where Merlin's installer puts it.
    /// <b>Left alone</b> — a definition this code does not recognise is one somebody else wrote, and
    /// guessing at it risks the one thing this must never do: leave a machine with no schedule.
    /// </summary>
    Unrecognised,
}

/// <summary>The outcome of comparing one schedule definition against the target cadence.</summary>
/// <param name="Shape">What was found.</param>
/// <param name="Current">
/// The interval the definition repeats at today, or <c>null</c> when it could not be read.
/// </param>
/// <param name="Text">
/// The definition rewritten to the target cadence when <see cref="Shape"/> is
/// <see cref="ScheduleShape.Retargeted"/>; otherwise the original, untouched.
/// </param>
public sealed record ScheduleRetarget(ScheduleShape Shape, TimeSpan? Current, string Text);

/// <summary>
/// Reads and rewrites the REPEAT INTERVAL of a schedule definition, and nothing else.
/// </summary>
/// <remarks>
/// <para>
/// <b>The canonical shape is whatever Merlin's installer wrote, and only the interval moves.</b>
/// The installer (<c>AgentInstallScriptEndpoint</c> in the Merlin repository) owns names, labels,
/// paths, the run-as account, the boot and proving-run triggers and the random delays. Regenerating
/// a whole definition here would be a second copy of that installer, and the two would drift — so
/// every rewrite is a substitution of the one value inside the definition that is already on the
/// machine, and every other byte is kept. That also keeps a machine installed to a non-default path
/// pointing where it was installed.
/// </para>
/// <para>
/// <b>Pure.</b> No file, process or clock, so every shape the three platforms produce can be pinned
/// by a test on any machine.
/// </para>
/// </remarks>
public static partial class ScheduleDefinition
{
    private static readonly XNamespace _task = "http://schemas.microsoft.com/windows/2004/02/mit/task";

    /// <summary>Compares a definition against a cadence and rewrites it when they differ.</summary>
    /// <param name="format">How the definition is written down.</param>
    /// <param name="text">The definition as it stands on the machine.</param>
    /// <param name="cadence">The interval it should repeat at.</param>
    /// <returns>What was found, and the text to write when it differs.</returns>
    public static ScheduleRetarget Retarget(ScheduleFormat format, string text, TimeSpan cadence)
    {
        ArgumentNullException.ThrowIfNull(text);

        return format switch
        {
            ScheduleFormat.SystemdTimer => RetargetSystemd(text, cadence),
            ScheduleFormat.LaunchdPlist => RetargetLaunchd(text, cadence),
            ScheduleFormat.TaskSchedulerXml => RetargetTaskScheduler(text, cadence),
            _ => new ScheduleRetarget(ScheduleShape.Unrecognised, null, text),
        };
    }

    /// <summary>Says an interval the way a person reads it: "every hour", "every 6 hours".</summary>
    /// <param name="interval">The interval, or <c>null</c> when it could not be read.</param>
    /// <returns>The phrase.</returns>
    public static string Describe(TimeSpan? interval) => interval switch
    {
        null => "an interval that could not be read",
        { TotalHours: 1 } => "every hour",
        { } i when i.TotalHours >= 1 && i.TotalHours == Math.Floor(i.TotalHours) =>
            $"every {i.TotalHours.ToString(CultureInfo.InvariantCulture)} hours",
        { } i when i.TotalMinutes == Math.Floor(i.TotalMinutes) =>
            $"every {i.TotalMinutes.ToString(CultureInfo.InvariantCulture)} minutes",
        { } i => $"every {i.TotalSeconds.ToString(CultureInfo.InvariantCulture)} seconds",
    };

    // ---------------------------------------------------------------- systemd

    /// <summary>
    /// <c>OnUnitActiveSec=</c> — the steady-state repeat. <c>OnBootSec</c> and <c>OnActiveSec</c>
    /// are the boot and proving-run bounds; they are the installer's and are never touched here.
    /// </summary>
    [GeneratedRegex(@"^(?<lead>[ \t]*OnUnitActiveSec[ \t]*=[ \t]*)(?<value>[^\r\n]*?)[ \t]*$", RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex OnUnitActiveSec();

    [GeneratedRegex(@"(?<number>\d+(?:\.\d+)?)[ \t]*(?<unit>[a-zA-Z]*)", RegexOptions.CultureInvariant)]
    private static partial Regex SystemdSpanPart();

    private static ScheduleRetarget RetargetSystemd(string text, TimeSpan cadence)
    {
        MatchCollection matches = OnUnitActiveSec().Matches(text);

        // EXACTLY ONE. systemd accepts the setting more than once and fires on each, so a unit
        // carrying two is not one this code can say anything certain about.
        if (matches.Count != 1)
        {
            return new ScheduleRetarget(ScheduleShape.Unrecognised, null, text);
        }

        Match match = matches[0];
        TimeSpan? current = ParseSystemdSpan(match.Groups["value"].Value);

        if (current == cadence)
        {
            return new ScheduleRetarget(ScheduleShape.Matches, current, text);
        }

        // The installer's own spelling: whole seconds with an "s" suffix.
        string seconds = ((long)cadence.TotalSeconds).ToString(CultureInfo.InvariantCulture) + "s";
        Group value = match.Groups["value"];
        string rewritten = string.Concat(text.AsSpan(0, value.Index), seconds, text.AsSpan(value.Index + value.Length));

        return new ScheduleRetarget(ScheduleShape.Retargeted, current, rewritten);
    }

    /// <summary>
    /// Parses a systemd time span — <c>21600s</c>, <c>6h</c>, <c>1h 30min</c>, a bare number of
    /// seconds — or returns <c>null</c>. An unreadable value is rewritten rather than trusted.
    /// </summary>
    /// <param name="value">The value after <c>=</c>.</param>
    /// <returns>The span, or <c>null</c>.</returns>
    public static TimeSpan? ParseSystemdSpan(string value)
    {
        ArgumentNullException.ThrowIfNull(value);

        string trimmed = value.Trim();

        if (trimmed.Length == 0)
        {
            return null;
        }

        double totalSeconds = 0;
        int consumed = 0;

        foreach (Match part in SystemdSpanPart().Matches(trimmed))
        {
            // Anything between two parts other than whitespace means this is not a span.
            if (trimmed[consumed..part.Index].Trim().Length != 0)
            {
                return null;
            }

            double number = double.Parse(part.Groups["number"].Value, CultureInfo.InvariantCulture);
            double? scale = part.Groups["unit"].Value.ToLowerInvariant() switch
            {
                "" or "s" or "sec" or "second" or "seconds" => 1,
                "ms" or "msec" => 0.001,
                "m" or "min" or "minute" or "minutes" => 60,
                "h" or "hr" or "hour" or "hours" => 3600,
                "d" or "day" or "days" => 86400,
                "w" or "week" or "weeks" => 604800,
                _ => null,
            };

            if (scale is not { } multiplier)
            {
                return null;
            }

            totalSeconds += number * multiplier;
            consumed = part.Index + part.Length;
        }

        return consumed == 0 || trimmed[consumed..].Trim().Length != 0
            ? null
            : TimeSpan.FromSeconds(totalSeconds);
    }

    // ---------------------------------------------------------------- launchd

    /// <summary>
    /// The installer writes <c>&lt;key&gt;StartInterval&lt;/key&gt;&lt;integer&gt;N&lt;/integer&gt;</c>.
    /// A text substitution rather than a parse-and-save: the property list carries a DOCTYPE, and
    /// re-serialising it would rewrite bytes nobody asked to change.
    /// </summary>
    [GeneratedRegex(@"(?<lead><key>\s*StartInterval\s*</key>\s*<integer>\s*)(?<value>[^<]*?)(?<tail>\s*</integer>)", RegexOptions.CultureInvariant)]
    private static partial Regex StartInterval();

    private static ScheduleRetarget RetargetLaunchd(string text, TimeSpan cadence)
    {
        MatchCollection matches = StartInterval().Matches(text);

        if (matches.Count != 1)
        {
            return new ScheduleRetarget(ScheduleShape.Unrecognised, null, text);
        }

        Group value = matches[0].Groups["value"];
        TimeSpan? current = long.TryParse(value.Value, NumberStyles.None, CultureInfo.InvariantCulture, out long seconds)
            ? TimeSpan.FromSeconds(seconds)
            : null;

        if (current == cadence)
        {
            return new ScheduleRetarget(ScheduleShape.Matches, current, text);
        }

        string target = ((long)cadence.TotalSeconds).ToString(CultureInfo.InvariantCulture);
        string rewritten = string.Concat(text.AsSpan(0, value.Index), target, text.AsSpan(value.Index + value.Length));

        return new ScheduleRetarget(ScheduleShape.Retargeted, current, rewritten);
    }

    // ---------------------------------------------------------------- Task Scheduler

    private static ScheduleRetarget RetargetTaskScheduler(string text, TimeSpan cadence)
    {
        XDocument document;

        try
        {
            // Task Scheduler's export carries no DTD; prohibiting one costs nothing and closes the
            // entity-expansion door on a document a SYSTEM process is about to register.
            using StringReader reader = new(text);
            using XmlReader xml = XmlReader.Create(reader, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit });
            document = XDocument.Load(xml);
        }
        catch (XmlException)
        {
            return new ScheduleRetarget(ScheduleShape.Unrecognised, null, text);
        }

        // The agent's task has a boot trigger and ONE repeating trigger; the updater's has a
        // one-shot proving run and ONE repeating trigger. Exactly one repetition is the shape
        // the installer writes — anything else was written by somebody else.
        List<XElement> intervals = [.. document.Descendants(_task + "Repetition").Elements(_task + "Interval")];

        if (intervals.Count != 1)
        {
            return new ScheduleRetarget(ScheduleShape.Unrecognised, null, text);
        }

        XElement interval = intervals[0];
        TimeSpan? current;

        try
        {
            current = XmlConvert.ToTimeSpan(interval.Value.Trim());
        }
        catch (FormatException)
        {
            current = null;
        }

        if (current == cadence)
        {
            return new ScheduleRetarget(ScheduleShape.Matches, current, text);
        }

        // PT1H — the spelling New-TimeSpan -Hours 1 serialises to in the installer.
        interval.Value = XmlConvert.ToString(cadence);

        // schtasks /Create /XML reads the declared encoding, and the file is written as UTF-16.
        string rewritten = "<?xml version=\"1.0\" encoding=\"UTF-16\"?>" + Environment.NewLine
            + document.Root!.ToString(SaveOptions.None);

        return new ScheduleRetarget(ScheduleShape.Retargeted, current, rewritten);
    }
}
