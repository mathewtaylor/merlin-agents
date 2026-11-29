using System.Globalization;
using System.Text.Json;

namespace Merlin.Agent.Core.Collection;

/// <summary>
/// Turns the console user's screen-saver and password-delay settings into one screen-lock timeout.
/// </summary>
/// <remarks>
/// <para>
/// <b>The timeout is the screen-saver delay PLUS the "require password after" delay.</b> A Mac
/// whose screen saver starts after five minutes and asks for the password five minutes after that
/// is unlocked-by-anyone for at most ten, and ten is what Merlin grades. Neither number alone is
/// the answer, which is why the older reading (<c>grace_period</c> by itself) was refused.
/// </para>
/// <para>
/// <b>Anything that cannot be read is <c>null</c>, never a pass.</b> A missing screen-saver delay,
/// a screen saver set to never start (the display may still sleep and lock, which this reading does
/// not see), an unparsable value or an empty result all mean "not observed". Only an observed
/// "does not require a password" is reported as <c>0</c>, the same spelling the rest of the agent
/// uses for "never locks".
/// </para>
/// <para>
/// Pure and static, like <see cref="MacOsSoftwareUpdate"/>: running the query lives in the host
/// reader, deciding what its rows MEAN lives here, where a fixture can reach it.
/// </para>
/// </remarks>
public static class MacOsScreenLock
{
    /// <summary>The SQL the host reader runs, in the console user's session.</summary>
    /// <remarks>
    /// One statement so it is one process. Each row is a key and a value; the rows carry no user
    /// name, uid or session. <c>host = 'current'</c> pins the per-machine screen-saver preference.
    /// </remarks>
    public const string Sql =
        "SELECT 'enabled' AS k, enabled AS v FROM screenlock "
        + "UNION ALL SELECT 'grace', grace_period FROM screenlock "
        + "UNION ALL SELECT 'idle', value FROM preferences "
        + "WHERE domain = 'com.apple.screensaver' AND key = 'idleTime' AND host = 'current';";

    /// <summary>Reads the combined lock timeout, in seconds, out of osquery's JSON rows.</summary>
    /// <param name="json">Standard output from <c>osqueryi --json</c> for <see cref="Sql"/>.</param>
    /// <returns>Seconds; <c>0</c> where no password is required; <c>null</c> where not observed.</returns>
    public static int? Parse(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return null;
        }

        string? enabled = null;
        string? grace = null;
        string? idle = null;

        try
        {
            using JsonDocument document = JsonDocument.Parse(json);

            if (document.RootElement.ValueKind != JsonValueKind.Array)
            {
                return null;
            }

            foreach (JsonElement row in document.RootElement.EnumerateArray())
            {
                if (row.ValueKind != JsonValueKind.Object
                    || !row.TryGetProperty("k", out JsonElement key)
                    || !row.TryGetProperty("v", out JsonElement value))
                {
                    continue;
                }

                string? text = value.ValueKind == JsonValueKind.String ? value.GetString() : value.ToString();

                switch (key.GetString())
                {
                    case "enabled":
                        enabled = text;
                        break;
                    case "grace":
                        grace = text;
                        break;
                    case "idle":
                        idle = text;
                        break;
                }
            }
        }
        catch (JsonException)
        {
            return null;
        }

        if (enabled == "0")
        {
            return 0;
        }

        if (enabled != "1"
            || !TryWhole(grace, out int graceSeconds)
            || !TryWhole(idle, out int idleSeconds)
            || idleSeconds == 0)
        {
            return null;
        }

        long total = (long)idleSeconds + graceSeconds;

        return total > int.MaxValue ? null : (int)total;
    }

    private static bool TryWhole(string? text, out int seconds) =>
        int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out seconds);
}
