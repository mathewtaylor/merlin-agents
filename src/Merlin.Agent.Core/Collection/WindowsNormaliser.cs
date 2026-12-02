using Merlin.Agent.Core.Contracts;
using static Merlin.Agent.Core.Collection.ReadingParsers;

namespace Merlin.Agent.Core.Collection;

/// <summary>
/// Turns Windows osquery result sets into the wire payload.
/// </summary>
/// <remarks>
/// <para>
/// <b>Pure and static.</b> Every not-observed decision in the agent is made here, so all of them are
/// testable against fixture rows without a Windows machine — which matters because the not-observed
/// path is the one that never shows up on a healthy developer laptop and is exactly the path that
/// must not degrade into a false <c>false</c>.
/// </para>
/// <para>
/// <b>The rule, everywhere: absent or unparseable becomes <c>null</c>.</b> Never a default, never a
/// zero, never a <c>false</c>. Merlin reads null as "not observed" and will not fail a control on
/// it; it reads <c>false</c> as an observation that a protection is off, which raises one.
/// </para>
/// </remarks>
public static class WindowsNormaliser
{
    /// <summary>Builds the report payload from a collection run.</summary>
    /// <param name="results">The osquery result sets.</param>
    /// <param name="collectedAt">When the collection ran.</param>
    /// <param name="agentVersion">This agent's version.</param>
    /// <param name="osqueryVersion">The osquery build used.</param>
    /// <returns>The payload.</returns>
    /// <exception cref="ArgumentNullException">When <paramref name="results"/> is null.</exception>
    public static AgentReportPayload ToPayload(
        OsqueryResults results,
        DateTimeOffset collectedAt,
        string agentVersion,
        string? osqueryVersion)
    {
        ArgumentNullException.ThrowIfNull(results);

        string? edition = results.Value("os_edition", "data");

        return new AgentReportPayload(
            CollectedAt: collectedAt,
            AgentVersion: agentVersion,
            OsqueryVersion: osqueryVersion,
            Platform: AgentPlatform.Windows,
            Hostname: results.Value("system_info", "hostname") ?? Environment.MachineName,
            MachineGuid: results.Value("machine_guid", "data"),
            SerialNumber: results.Value("system_info", "hardware_serial"),
            Manufacturer: results.Value("system_info", "hardware_vendor"),
            Model: results.Value("system_info", "hardware_model"),
            ChassisType: ChassisName(results.Value("chassis", "chassis_types")),
            EntraDeviceId: JoinValue(results, "DeviceId"),
            EntraTenantId: JoinValue(results, "TenantId"),
            Os: new AgentOsReading(
                results.Value("os_version", "name"),
                results.Value("os_version", "version"),
                results.Value("os_version", "build"),
                edition,
                Distribution: null),
            Encryption: Volumes(results, edition),
            AntiMalware: AntiMalware(results),
            Hardening: Hardening(results),
            Patching: Patching(results),
            Accounts: Accounts(results),
            Capacity: Capacity(results),
            Software: SoftwareInventoryReader.Read(results, _software));
    }

    /// <summary>
    /// The installed-programs list, as Add/Remove Programs shows it.
    /// </summary>
    /// <remarks>
    /// osquery's <c>programs</c> table also reads per-user installs from loaded user hives. Only
    /// the name, version and publisher are selected, so nothing says WHOSE hive a program came from
    /// — the machine's inventory includes it, the person is not named.
    /// </remarks>
    private static readonly SoftwareSource[] _software =
        [new("software", "name", "version", "publisher", WindowsStorePackages.IsSystemPackage)];

    /// <summary>
    /// Reads one value out of the Entra join-info rows.
    /// </summary>
    /// <remarks>
    /// The query itself already restricts to <c>DeviceId</c> and <c>TenantId</c>, so no user field
    /// ever reaches this method. This lookup is by name for the same reason: if the query is ever
    /// widened by mistake, nothing here starts forwarding new values.
    /// </remarks>
    private static string? JoinValue(OsqueryResults results, string name)
    {
        foreach (Dictionary<string, string> row in results.Rows("entra_join"))
        {
            if (row.TryGetValue("name", out string? key)
                && string.Equals(key, name, StringComparison.Ordinal)
                && row.TryGetValue("data", out string? data)
                && !string.IsNullOrWhiteSpace(data))
            {
                return data.Trim();
            }
        }

        return null;
    }

    /// <summary>
    /// Normalises per-volume encryption.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>The Home-edition case is the whole reason this is not two lines.</b> On Home, BitLocker is
    /// unavailable but Device Encryption may be active, and <c>bitlocker_info</c> is how both are
    /// reported. So an unprotected volume on Home is <see cref="DiskEncryptionMethod.NotSupportedOnEdition"/>
    /// — a licensing fact — while an unprotected volume on Pro is
    /// <see cref="DiskEncryptionMethod.None"/>, which is somebody having switched it off. Merlin
    /// grades only the second.
    /// </para>
    /// <para>
    /// An EMPTY result is <c>null</c>, not an empty list: no rows means the table could not be read
    /// (a common outcome without administrative rights), and reporting that as "no encrypted
    /// volumes" would fail every such machine.
    /// </para>
    /// </remarks>
    private static List<AgentVolumeReading>? Volumes(OsqueryResults results, string? edition)
    {
        IReadOnlyList<Dictionary<string, string>> rows = results.Rows("bitlocker");

        if (rows.Count == 0)
        {
            return null;
        }

        bool? isHome = IsHomeEdition(edition);
        List<AgentVolumeReading> volumes = [];

        foreach (Dictionary<string, string> row in rows)
        {
            string volume = Column(row, "drive_letter") ?? "?";
            int? protection = ParseInt(Column(row, "protection_status"));
            int? percent = ParseInt(Column(row, "percentage_encrypted"));

            DiskEncryptionMethod method;

            if (protection is null)
            {
                method = DiskEncryptionMethod.NotObserved;
            }
            else if (protection == 2)
            {
                // PROTECTION_STATUS 2 IS "UNKNOWN — VOLUME LOCKED", NOT "UNPROTECTED". A locked
                // volume is one the agent could not inspect, so the honest answer is NOT OBSERVED.
                // Falling through to the branch below graded it as encryption OFF and manufactured
                // a nonconformity against a machine that may be correctly encrypted — which is the
                // dangerous direction, because a machine wrongly failing gets chased and a machine
                // wrongly passing gets certified.
                //
                // The four-state enum exists precisely so this case does not collapse into None.
                method = DiskEncryptionMethod.NotObserved;
            }
            else if (protection == 1)
            {
                // The volume IS encrypted whichever edition this is, and that is the fact the
                // control turns on — an unknown edition costs the MECHANISM's name, not the
                // reading, so it is named for the ordinary case rather than discarded.
                method = isHome is true
                    ? DiskEncryptionMethod.DeviceEncryption
                    : DiskEncryptionMethod.BitLocker;
            }
            else
            {
                // AN UNKNOWN EDITION MUST NOT GRADE. Unprotected on Home is a licensing fact and
                // unprotected on Pro is somebody switching it off; only the second is a finding.
                // Without knowing which, asserting either is a guess, and one of the two guesses
                // raises a nonconformity against a machine that cannot comply.
                method = isHome switch
                {
                    true => DiskEncryptionMethod.NotSupportedOnEdition,
                    false => DiskEncryptionMethod.None,
                    null => DiskEncryptionMethod.NotObserved,
                };
            }

            // `Protected` IS THE RAW OBSERVATION; `Method` IS THE GRADED CONCLUSION. They differ
            // on purpose — an unprotected volume whose EDITION could not be read still reports
            // Protected = false, because the encryption state itself WAS read and only the grading
            // is withheld. Deriving the bool from the method collapses that, and three existing
            // tests say so.
            //
            // What has to change is narrower: status 2 means the status is UNKNOWN, so
            // `protection == 1` reports FALSE for a locked volume — the same untrue statement one
            // field over, and the one a consumer reading the bool rather than the enum acts on.
            volumes.Add(new AgentVolumeReading(
                volume,
                method,
                protection is null or 2 ? null : protection == 1,
                percent));
        }

        return volumes;
    }

    /// <summary>
    /// Whether an <c>EditionID</c> denotes a Home edition.
    /// </summary>
    /// <remarks>
    /// <b>Windows Home's EditionID is literally <c>Core</c>, not <c>Home</c>.</b> Matching on the
    /// word "Home" therefore misses every actual Home machine — which would classify a retail laptop
    /// that cannot encrypt as one where somebody switched encryption off, and raise a nonconformity
    /// against the exact fleet this agent exists to serve. The registry values are
    /// <c>Core</c>, <c>CoreN</c>, <c>CoreSingleLanguage</c> and <c>CoreCountrySpecific</c>; the
    /// friendly product name ("Windows 11 Home") is also accepted because some machines report the
    /// caption here instead.
    /// </remarks>
    private static bool? IsHomeEdition(string? edition)
    {
        // UNREAD IS NOT "NOT HOME". Returning false here made a missing edition indistinguishable
        // from a Pro machine, and the caller grades an unprotected volume on Pro as somebody having
        // switched encryption off. So a collection that ran out of budget before reaching
        // `os_edition` — or one where that query simply returned nothing — raised a nonconformity
        // against a Home laptop that cannot encrypt at all, which is the exact harm the remarks
        // above describe and the reason the naive name check was rejected.
        if (string.IsNullOrWhiteSpace(edition))
        {
            return null;
        }

        string value = edition.Trim();

        return value.StartsWith("Core", StringComparison.OrdinalIgnoreCase)
            || value.Contains("Home", StringComparison.OrdinalIgnoreCase);
    }

    private static AgentAntiMalwareReading? AntiMalware(OsqueryResults results)
    {
        string? product = results.Value("security_products", "name");
        string? state = results.Value("security_products", "state");
        string? centre = results.Value("security_center", "antivirus");

        if (product is null && state is null && centre is null)
        {
            return null;
        }

        // windows_security_products.state is "On"/"Off"; windows_security_center.antivirus is
        // "Good"/"Poor"/"Snoozed"/"Not Monitored". Neither reports signature age directly, so
        // up-to-date is inferred from the security centre's own verdict and left NULL when it says
        // nothing — an inferred false here would fail a working machine.
        bool? enabled = state is null
            ? centre is null ? null : string.Equals(centre, "Good", StringComparison.OrdinalIgnoreCase)
            : string.Equals(state, "On", StringComparison.OrdinalIgnoreCase);

        bool? upToDate = centre switch
        {
            null => null,
            "Good" => true,
            "Poor" => false,
            _ => null,
        };

        return new AgentAntiMalwareReading(product, enabled, upToDate, null);
    }

    private static AgentHardeningReading? Hardening(OsqueryResults results)
    {
        bool? firewall = FirewallAllProfiles(results);
        int? timeout = ParseInt(results.Value("inactivity_timeout", "data"));
        bool? secureBoot = ParseBool(results.Value("secure_boot", "secure_boot"));

        Dictionary<string, string>? tpm = results.First("tpm");
        bool? tpmPresent = tpm is null
            ? null
            : ParseBool(Column(tpm, "enabled")) == true && ParseBool(Column(tpm, "activated")) == true;
        string? tpmVersion = tpm is null ? null : Column(tpm, "spec_version");

        return firewall is null && timeout is null && secureBoot is null && tpmPresent is null
            ? null
            : new AgentHardeningReading(firewall, timeout, secureBoot, tpmPresent, tpmVersion);
    }

    /// <summary>
    /// Whether every firewall profile is enabled.
    /// </summary>
    /// <remarks>
    /// Windows has three profiles and the control is only met when all of them are on, so this is
    /// an AND across the rows. No rows at all is <c>null</c> — the registry read failed — rather
    /// than <c>true</c>, which "all zero of them are enabled" would otherwise vacuously produce.
    /// </remarks>
    private static bool? FirewallAllProfiles(OsqueryResults results)
    {
        IReadOnlyList<Dictionary<string, string>> rows = results.Rows("firewall_profiles");

        if (rows.Count == 0)
        {
            return null;
        }

        bool sawValue = false;
        bool allEnabled = true;

        foreach (Dictionary<string, string> row in rows)
        {
            int? value = ParseInt(Column(row, "data"));

            if (value is null)
            {
                continue;
            }

            sawValue = true;
            allEnabled &= value == 1;
        }

        return sawValue ? allEnabled : null;
    }

    private static AgentPatchingReading? Patching(OsqueryResults results)
    {
        // THE LATEST DATE IS CHOSEN HERE, AFTER PARSING — NEVER BY THE QUERY. Windows reports
        // installed_on as M/D/YYYY TEXT, so an ORDER BY sorts it alphabetically: "2/23/2026"
        // outranks "10/16/2026". Windows also removes superseded cumulative updates from the list,
        // so once October's replaced September's, a machine patched in October reported a February
        // leftover as its last update and failed the patch check by nine months. Every row is read
        // and an unparseable date is skipped rather than allowed to stand in for the rest.
        DateTimeOffset? latest = null;

        foreach (Dictionary<string, string> row in results.Rows("patches"))
        {
            if (!row.TryGetValue("installed_on", out string? installedOn))
            {
                continue;
            }

            DateTimeOffset? parsed = ParseDate(installedOn?.Trim());

            if (parsed is not null && (latest is null || parsed > latest))
            {
                latest = parsed;
            }
        }

        // The count of PENDING updates is deliberately absent in v1: osquery has no table for it,
        // and the Windows Update COM API is a dependency this agent does not want. Merlin's patch
        // rule falls back to the age of the last installed update, which IS observable here.
        return latest is null
            ? null
            : new AgentPatchingReading(null, latest);
    }

    private static AgentAccountsReading? Accounts(OsqueryResults results)
    {
        IReadOnlyList<string>? admins = AccountNames(results.Rows("local_admins"), "username");
        bool? complexity = PasswordComplexity(results);

        // The NUMERIC password policy is filled in by the Windows collector from `net accounts`,
        // which osquery has no equivalent for at the SAM level. Left null here and merged
        // afterwards. Complexity is the one half that comes from a table.
        return admins is null && complexity is null
            ? null
            : new AgentAccountsReading(admins, null, complexity, null);
    }

    /// <summary>
    /// Reads whether local passwords must meet complexity requirements.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>ONLY 0 AND 1 ARE ANSWERS.</b> osquery clamps the SCE "no value" sentinel to <c>-1</c>, so
    /// a machine whose policy could not be read reports <c>-1</c> — and reading that as
    /// <c>false</c> would fail it against a value nobody measured. That is the exact inversion
    /// Merlin's not-observed rule exists to prevent, and it is worth a switch of its own rather
    /// than leaning on <c>ParseBool</c> happening not to recognise "-1" today.
    /// </para>
    /// <para>
    /// <b>The rest of the local password policy is deliberately NOT taken from this table</b>, even
    /// though it carries length, both ages, history and the lockout threshold and would be immune
    /// to the English-label matching `net accounts` needs. Its <c>maximum_password_age</c> of
    /// <c>-1</c> cannot be told apart from "not configured", where `net accounts` prints the word
    /// "Unlimited" unambiguously. One value, one source.
    /// </para>
    /// </remarks>
    private static bool? PasswordComplexity(OsqueryResults results) =>
        ParseInt(results.Value("password_complexity", "password_complexity")) switch
        {
            1 => true,
            0 => false,
            _ => null,
        };

    private static AgentCapacityReading? Capacity(OsqueryResults results)
    {
        long? free = ParseLong(results.Value("system_drive", "free_space"));
        long? size = ParseLong(results.Value("system_drive", "size"));

        return free is null || size is null or 0
            ? null
            : new AgentCapacityReading((int)(free.Value * 100 / size.Value));
    }

    /// <summary>
    /// Maps a SMBIOS chassis type code to a name.
    /// </summary>
    /// <remarks>
    /// Only the codes that change how a machine should be read are named; anything else becomes
    /// <c>null</c> rather than a guess, because this value pre-fills an asset record and a wrong
    /// guess would be written into the A.5.9 inventory by whoever accepts it.
    /// </remarks>
    private static string? ChassisName(string? code) => code?.Trim() switch
    {
        "8" or "9" or "10" or "14" or "30" or "31" or "32" => "Laptop",
        "3" or "4" or "5" or "6" or "7" or "15" or "16" => "Desktop",
        "17" or "23" or "28" or "29" => "Server",
        _ => null,
    };
}
