using System.Security.Cryptography;
using Merlin.Agent.Core.Contracts;

namespace Merlin.Agent.Core.Update;

/// <summary>The result of one attempted component swap.</summary>
/// <param name="Outcome">
/// What happened, or <c>null</c> when nothing was attempted and there is nothing to report.
/// </param>
/// <param name="Detail">A sentence for the console and for <c>status</c>.</param>
/// <param name="InstalledVersion">The version now installed, when a swap succeeded.</param>
/// <param name="RetainedPrevious">
/// Whether a working previous binary was kept when this swap committed. <b>It distinguishes "a
/// working binary was lost" from "there was never one here"</b>, which recovery must not conflate:
/// only the first justifies refusing the release afterwards.
/// </param>
public sealed record SwapResult(
    AgentUpdateOutcome? Outcome,
    string Detail,
    string? InstalledVersion,
    bool RetainedPrevious = false)
{
    /// <summary>Nothing was attempted.</summary>
    /// <param name="detail">Why.</param>
    /// <returns>The result.</returns>
    public static SwapResult NothingToDo(string detail) => new(null, detail, null);

    /// <summary>Nothing was replaced.</summary>
    /// <param name="detail">Why.</param>
    /// <returns>The result.</returns>
    public static SwapResult Failed(string detail) =>
        new(AgentUpdateOutcome.Failed, detail, null);

    /// <summary>The component was replaced.</summary>
    /// <param name="detail">What happened.</param>
    /// <param name="version">The version now installed.</param>
    /// <returns>The result.</returns>
    /// <param name="retainedPrevious">Whether a working previous binary was kept.</param>
    public static SwapResult Succeeded(string detail, string version, bool retainedPrevious) =>
        new(AgentUpdateOutcome.Succeeded, detail, version, retainedPrevious);
}

/// <summary>
/// THE component-swap routine. One implementation, two callers.
/// </summary>
/// <remarks>
/// <para>
/// <b>The updater replaces the AGENT; the agent replaces the UPDATER. Neither ever replaces its own
/// running image.</b> That is the core safety property of the whole design, and it is enforced here
/// — in <see cref="SwapAsync"/> and in <see cref="Restore"/>, against the component named at
/// construction — rather than trusted to callers. A single self-updating binary has one
/// unrecoverable failure: if the image it swaps in cannot execute there is nothing left running on
/// the machine to put the old one back. The constructor takes the running component for no other
/// reason; without it this sentence was describing something two call sites happened to do.
/// </para>
/// <para>
/// <b>The order is download → verify → extract → EXECUTE → swap → retain the previous.</b> Running
/// the staged binary once, before anything is committed, is what catches an antivirus quarantine, a
/// wrong architecture and a missing dependency <b>while the working binary is still in place</b>. A
/// swap that verified only the hash would prove the bytes arrived intact and nothing about whether
/// they run on this machine.
/// </para>
/// <para>
/// <b>Replacing the agent replaces its query packs too.</b> The manifests are staged and checked
/// alongside the binary, before anything is committed, and renamed into place only after the binary
/// has landed — as a whole directory, never file by file. A failure at any point leaves the
/// <c>queries/</c> that was there. The swap runs inside the update turn, which holds the
/// machine-wide lock for its whole run, so no collection can be reading the packs while they move;
/// see <see cref="MachineLock"/>.
/// </para>
/// <para>
/// <b>The host allowlist is checked here, before any download</b>, so no caller can route around
/// it. See <see cref="PackageHosts"/> for why a server-side list is not the control it looks like.
/// </para>
/// <para>
/// <b>One swap per run, per process.</b> If both components are out of date, one moves now and the
/// other on a later run — enforced by <see cref="_swapped"/> rather than left to callers, because a
/// big-bang swap of both reintroduces the single point of failure the two-binary design exists to
/// remove.
/// </para>
/// </remarks>
public sealed class ComponentSwapper
{
    /// <summary>The largest archive that will be downloaded, as a sanity bound.</summary>
    private const long MaximumArchiveBytes = 256L * 1024 * 1024;

    private readonly AgentComponent _self;
    private readonly InstallLayout _layout;
    private readonly HttpClient _http;
    private readonly BinaryProbe _probe;
    private readonly Action<string> _log;

    private bool _swapped;

    /// <summary>Initialises a new instance of the <see cref="ComponentSwapper"/> class.</summary>
    /// <param name="self">
    /// Which component is running. <b>It is here so the never-replace-your-own-image rule is
    /// actually enforced by this class rather than merely described by it.</b> Without it the
    /// swapper cannot tell whose image it is overwriting, so the property rested entirely on two
    /// call sites passing the right argument — and this is public API in a library both binaries
    /// link, so the next caller would have believed the comment.
    /// </param>
    /// <param name="layout">Where the binaries live.</param>
    /// <param name="http">The client used to fetch a package.</param>
    /// <param name="probe">How a staged binary is executed before anything is committed.</param>
    /// <param name="log">Where progress and refusals are written.</param>
    public ComponentSwapper(
        AgentComponent self,
        InstallLayout layout,
        HttpClient http,
        BinaryProbe probe,
        Action<string> log)
    {
        ArgumentNullException.ThrowIfNull(layout);
        ArgumentNullException.ThrowIfNull(http);
        ArgumentNullException.ThrowIfNull(probe);
        ArgumentNullException.ThrowIfNull(log);

        _self = self;
        _layout = layout;
        _http = http;
        _probe = probe;
        _log = log;
    }

    /// <summary>
    /// Which component is running, so a caller can check it agrees with its own idea of that.
    /// </summary>
    public AgentComponent Self => _self;

    /// <summary>
    /// The refusal issued when something asks this process to replace its own running image.
    /// </summary>
    /// <param name="component">The component that was asked for.</param>
    /// <returns>The explanation.</returns>
    public static string SelfSwapRefusal(AgentComponent component) =>
        $"{InstallLayout.FileName(component)} is the binary making this call and will not replace "
        + "its own running image. The other component does that.";

    /// <summary>
    /// Replaces one component with a named version, or explains why it did not.
    /// </summary>
    /// <param name="component">
    /// The component to replace. <b>Never the caller's own</b> — callers pass
    /// <see cref="InstallLayout.Target"/> of what they are.
    /// </param>
    /// <param name="version">The version being installed.</param>
    /// <param name="packageEndpoint">Where to fetch the archive.</param>
    /// <param name="sha256">The archive's expected digest, lower-case hex.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>What happened.</returns>
    public async Task<SwapResult> SwapAsync(
        AgentComponent component,
        string version,
        string packageEndpoint,
        string sha256,
        CancellationToken cancellationToken = default)
    {
        // THE RULE, ENFORCED RATHER THAN ASSUMED. A process that overwrote its own image with one
        // that cannot execute would leave nothing running here able to put the old one back, which
        // is the single unrecoverable failure the two-binary design exists to remove.
        if (component == _self)
        {
            return SwapResult.Failed(SelfSwapRefusal(component));
        }

        // NEVER BOTH IN ONE RUN. If the agent and the updater are both behind, one moves now and
        // the other on a later run — after this one has proved itself by running. Enforced here so
        // no caller can decide otherwise.
        if (_swapped)
        {
            return SwapResult.NothingToDo(
                "A component was already replaced in this run. The other one moves on a later run, "
                + "after this one has proved it runs.");
        }

        if (string.IsNullOrWhiteSpace(version))
        {
            return SwapResult.Failed("No version was named, so nothing was fetched.");
        }

        // THE COMPILE-TIME ALLOWLIST, before a single byte is fetched. Merlin can name a version
        // and an address; it cannot name an address this agent will download from.
        if (!PackageHosts.IsAllowed(packageEndpoint))
        {
            return SwapResult.Failed(PackageHosts.Refusal(packageEndpoint));
        }

        if (string.IsNullOrWhiteSpace(sha256))
        {
            return SwapResult.Failed(
                "The advertisement carried no SHA-256, so nothing could be verified and nothing "
                + "was installed.");
        }

        string fileName = InstallLayout.FileName(component);
        string staging = Path.Combine(_layout.StagingDirectory, Guid.NewGuid().ToString("N"));

        try
        {
            // CREATING THE STAGING TREE IS INSIDE THE TRY, because it is one of the things most
            // likely to fail and the caller must hear about it as an OUTCOME. Outside it, an
            // install directory that cannot be created into threw straight out of this method, so
            // no LastUpdateOutcome was recorded and nothing reached Merlin — the whole failure
            // class invisible, with the updater exiting 1 on every scheduled run for ever.
            //
            // The whole staging tree is pruned first, not just this attempt's own directory. A
            // reboot or a kill mid-download leaves a partial package of up to 256 MB behind, and
            // since staging moved beside the binaries that is now litter in %ProgramFiles% or
            // /opt that nothing else would ever collect.
            TryDeleteDirectory(_layout.StagingDirectory);
            Directory.CreateDirectory(staging);

            string archivePath = Path.Combine(staging, "package");

            _log($"  fetching {version} for {fileName}...");

            string? downloadFailure = await DownloadAsync(packageEndpoint, archivePath, cancellationToken)
                .ConfigureAwait(false);

            if (downloadFailure is not null)
            {
                return SwapResult.Failed(downloadFailure);
            }

            string actual = Digest(archivePath);

            if (!string.Equals(actual, sha256.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                return SwapResult.Failed(
                    $"Hash mismatch for {packageEndpoint}. Expected {sha256.Trim()} but got "
                    + $"{actual}. Nothing was installed.");
            }

            string stagedBinary = Path.Combine(staging, fileName);

            if (!PackageArchive.TryExtract(archivePath, fileName, stagedBinary))
            {
                return SwapResult.Failed(
                    $"The {version} package carries no {fileName}. Nothing was installed.");
            }

            MakeExecutable(stagedBinary);

            // THE AGENT'S QUERY PACKS ARE STAGED WITH IT, before anything is committed. An archive
            // that breaches a cap here throws, and the swap fails with the binary AND the packs
            // untouched. A package with no packs, or a partial one, still replaces the binary —
            // the manifests the machine already has keep working, as they did before the packs
            // were refreshed at all.
            string stagedQueries = Path.Combine(staging, "queries");
            QueryPackExtraction packs = component == AgentComponent.Agent
                ? PackageArchive.ExtractQueryPacks(archivePath, stagedQueries)
                : QueryPackExtraction.Absent;

            // EXECUTE BEFORE COMMIT. A quarantined, wrong-architecture or dependency-missing binary
            // fails here, with the working one still in place and the machine still reporting.
            ProbeResult probed = _probe.Execute(stagedBinary, "--version", TimeSpan.FromSeconds(60));

            if (!probed.Ran)
            {
                return SwapResult.Failed(
                    $"The staged {fileName} would not execute, so nothing was replaced. "
                    + probed.Output.Trim());
            }

            // A BINARY THAT SAID NOTHING HAS NOT IDENTIFIED ITSELF, and falling back to the
            // advertised string here recorded the operator's own input as though the binary had
            // stated it. That is the field the never-install-this-again rule compares against, and
            // the substitution is undetectable afterwards: the mismatch warning below cannot fire,
            // because the value it compares was copied from the thing it is compared to. The probe
            // already refuses a binary whose output could not be READ; this is the same question
            // for a binary that ran, was read completely, and printed nothing.
            if (BinaryProbe.FirstLine(probed.Output) is not { } reported)
            {
                return SwapResult.Failed(
                    $"The staged {fileName} ran but printed no version, so there is nothing to "
                    + "record it as and it was not installed.");
            }

            if (!AgentVersionInfo.Matches(reported, version))
            {
                // A warning, not a refusal. The advertised string is whatever an operator typed
                // into Merlin, and refusing over a spelling would strand a fleet on a working
                // binary it is not allowed to install. The version RECORDED below is the one the
                // binary itself stated, which is the only one that is true.
                _log($"  note: the package advertised {version} but the binary reports {reported}.");
            }

            string failure = Commit(component, stagedBinary, out bool retainedPrevious);

            if (failure.Length > 0)
            {
                return SwapResult.Failed(failure);
            }

            _swapped = true;

            string queries = component == AgentComponent.Agent
                ? " " + RefreshQueries(packs, stagedQueries, retainedPrevious, version)
                : string.Empty;

            return SwapResult.Succeeded(
                (retainedPrevious
                    ? $"{fileName} replaced with {reported}. The previous binary is retained beside it."
                    : $"{fileName} installed at {reported}. There was no previous binary to retain.")
                + queries,
                reported,
                retainedPrevious);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException
            or HttpRequestException or InvalidDataException or TaskCanceledException)
        {
            return SwapResult.Failed($"{fileName} was not replaced: {exception.Message}");
        }
        finally
        {
            TryDeleteDirectory(staging);
        }
    }

    /// <summary>
    /// Puts a component's previous binary back.
    /// </summary>
    /// <remarks>
    /// <b>The other half of mutual recovery.</b> Called when the component that was replaced has
    /// not run inside its window — which, for a scheduled invocation rather than a resident daemon,
    /// is the only evidence available that a swapped-in binary does not work. It counts against the
    /// one-swap-per-run rule for the same reason a swap does.
    /// </remarks>
    /// <param name="component">The component to restore.</param>
    /// <returns>What happened.</returns>
    public SwapResult Restore(AgentComponent component)
    {
        string fileName = InstallLayout.FileName(component);
        string previous = _layout.PreviousPathOf(component);
        string current = _layout.PathOf(component);

        // Restoring your own image is the same prohibition as swapping it: the file being replaced
        // is the one this process is running out of.
        if (component == _self)
        {
            return SwapResult.Failed(SelfSwapRefusal(component));
        }

        if (_swapped)
        {
            return SwapResult.NothingToDo("A component was already moved in this run.");
        }

        if (!File.Exists(previous))
        {
            return SwapResult.NothingToDo(
                $"There is no retained previous {fileName} to restore.");
        }

        try
        {
            string broken = current + ".failed";
            bool movedAside = false;

            if (File.Exists(current))
            {
                File.Move(current, broken, overwrite: true);
                movedAside = true;
            }

            try
            {
                File.Move(previous, current, overwrite: true);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                // Put the broken one back rather than leaving NOTHING there. It does not work, but
                // a component that is absent cannot even be diagnosed, and on the agent that is up
                // to a day of silence before anything looks at this machine again. Commit already
                // reasons this way for the same reason.
                if (movedAside && !File.Exists(current))
                {
                    TryMoveBack(broken, current);
                }

                throw;
            }

            MakeExecutable(current);

            _swapped = true;

            string? restored = _probe.Version(current);

            string queries = component == AgentComponent.Agent ? RestoreQueries() : string.Empty;

            return new SwapResult(
                AgentUpdateOutcome.Reverted,
                $"{fileName} did not run inside its window, so the previous binary "
                + $"({restored ?? "unknown version"}) was restored. The one that failed is kept "
                + $"beside it as {Path.GetFileName(broken)}.{queries}",
                restored);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return SwapResult.Failed($"{fileName} could not be restored: {exception.Message}");
        }
    }

    /// <summary>
    /// Moves the staged binary into place, retaining the outgoing one.
    /// </summary>
    /// <remarks>
    /// <b>Move the current one aside, then move the new one in.</b> Overwriting in place would fail
    /// on Windows for a binary anything holds open, and — worse — a failure halfway would leave no
    /// copy of the working binary anywhere. Renaming first means the previous image survives every
    /// failure mode, and is what the OTHER component restores from.
    /// </remarks>
    private string Commit(AgentComponent component, string stagedBinary, out bool retainedPrevious)
    {
        string fileName = InstallLayout.FileName(component);
        string current = _layout.PathOf(component);
        string previous = _layout.PreviousPathOf(component);
        bool retained = false;

        retainedPrevious = false;

        try
        {
            // ONLY RETAIN A BINARY THAT ACTUALLY RUNS — and, just as importantly, NEVER DELETE
            // ONE. "There is no previous" is a state the recovery path handles; "there is a
            // previous that does not work" is one it cannot, because it would put that binary back
            // and call the machine recovered. So an unprovable outgoing binary is simply not
            // promoted, and whatever `.previous` already holds — a binary that did run — is left
            // exactly where it is, which is strictly better than either alternative.
            //
            // It must not delete, because the probe cannot tell "ran and refused" from "could not
            // be asked": a process-creation failure and a thirty-second timeout under an antivirus
            // scan both read as no version. Deleting the only copy of a working binary because a
            // probe timed out is a worse failure than the one this rule exists to prevent.
            if (File.Exists(current) && _probe.Version(current) is not null)
            {
                File.Move(current, previous, overwrite: true);
                retained = true;
                retainedPrevious = true;
            }
            else if (File.Exists(current))
            {
                _log($"  the {fileName} being replaced could not be shown to run, so it is not "
                    + "being promoted to the fallback. Whatever is already retained stays.");
            }

            File.Move(stagedBinary, current, overwrite: true);
            MakeExecutable(current);

            return string.Empty;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            if (retained && !File.Exists(current))
            {
                // Put it back. A half-finished swap that left no binary at all is the one outcome
                // this whole design exists to prevent.
                try
                {
                    File.Move(previous, current, overwrite: true);
                }
                catch (IOException)
                {
                    return $"{fileName} could not be replaced ({exception.Message}) and the "
                        + $"previous binary could not be put back either. It is at {previous}.";
                }
            }

            return $"{fileName} was not replaced: {exception.Message}";
        }
    }

    /// <summary>
    /// Renames the staged query packs into place, after the agent binary has landed.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>After the binary, never before.</b> A new pack beside an OLD binary is the one pairing that
    /// can do harm: a binary from before the inventory gate would run the software queries
    /// unconditionally. The reverse — a new binary on the old pack — is exactly the state every
    /// machine was in before this refresh existed, and degrades to "not observed".
    /// </para>
    /// <para>
    /// <b>Two directory renames, with the old one put back if the second fails.</b> No platform
    /// offers an atomic exchange of two non-empty directories, so the guarantee is the one that can
    /// be given: at every instant there is a complete <c>queries/</c> on disk or none, never a
    /// mixture, and no collection runs in the gap because this whole turn holds the machine lock.
    /// The staged directory sits under the install directory, so both renames stay on one volume.
    /// </para>
    /// <para>
    /// <b>The outgoing pack is retained only beside a retained binary</b>, so <c>queries.previous</c>
    /// always belongs to <c>merlin-agent.previous</c>. When the binary was not promoted, neither is
    /// the pack, and whatever was retained before stays paired with what it came with.
    /// </para>
    /// <para>
    /// <b>It never fails the swap.</b> The binary has already landed and been recorded; reporting
    /// Failed now would have the next run replace a working binary a second time. The sentence it
    /// returns says what happened to the packs, and goes into the swap's detail.
    /// </para>
    /// </remarks>
    private string RefreshQueries(
        QueryPackExtraction packs,
        string stagedQueries,
        bool retainedPrevious,
        string version)
    {
        switch (packs)
        {
            case QueryPackExtraction.Absent:
                return $"The {version} package carries no query packs, so the installed ones stay.";
            case QueryPackExtraction.Incomplete:
                return $"The {version} package's query packs were incomplete or unreadable, so the "
                    + "installed ones stay.";
        }

        string live = _layout.QueriesDirectory;
        string previous = _layout.PreviousQueriesDirectory;
        string aside = retainedPrevious
            ? previous
            : Path.Combine(_layout.StagingDirectory, "queries.outgoing-" + Guid.NewGuid().ToString("N"));
        bool movedAside = false;

        try
        {
            if (Directory.Exists(live))
            {
                if (retainedPrevious)
                {
                    TryDeleteDirectory(previous);
                }

                Directory.Move(live, aside);
                movedAside = true;
            }

            Directory.Move(stagedQueries, live);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            if (movedAside && !Directory.Exists(live))
            {
                try
                {
                    Directory.Move(aside, live);
                }
                catch (Exception second) when (second is IOException or UnauthorizedAccessException)
                {
                    _log($"  the query packs could not be refreshed ({exception.Message}) and the "
                        + $"previous ones could not be put back either. They are at {aside}.");

                    return $"The query packs could not be refreshed and are at {aside}.";
                }
            }

            _log($"  the query packs were not refreshed: {exception.Message}");

            return $"The query packs were not refreshed ({exception.Message}); the installed ones stay.";
        }

        if (!retainedPrevious && movedAside)
        {
            TryDeleteDirectory(aside);
        }

        return "The query packs were refreshed with it.";
    }

    /// <summary>
    /// Puts the retained query packs back beside a restored agent.
    /// </summary>
    /// <remarks>
    /// A restored binary paired with the pack that came after it can run queries it predates —
    /// see <see cref="InstallLayout.PreviousQueriesDirectory"/>. Like the refresh, it never fails
    /// the revert: the binary is back, and that is the outcome the other component acts on.
    /// </remarks>
    /// <returns>A sentence for the revert's detail, or empty when there was nothing retained.</returns>
    private string RestoreQueries()
    {
        string live = _layout.QueriesDirectory;
        string previous = _layout.PreviousQueriesDirectory;
        string failed = live + ".failed";

        if (!Directory.Exists(previous))
        {
            return string.Empty;
        }

        bool movedAside = false;

        try
        {
            if (Directory.Exists(live))
            {
                TryDeleteDirectory(failed);
                Directory.Move(live, failed);
                movedAside = true;
            }

            Directory.Move(previous, live);

            return " Its query packs were restored with it.";
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            if (movedAside && !Directory.Exists(live))
            {
                try
                {
                    Directory.Move(failed, live);
                }
                catch (Exception second) when (second is IOException or UnauthorizedAccessException)
                {
                    // Nothing further to try; the message below names where they are.
                }
            }

            _log($"  the retained query packs could not be restored: {exception.Message}");

            return $" Its query packs could not be restored ({exception.Message}).";
        }
    }

    private async Task<string?> DownloadAsync(
        string endpoint,
        string destination,
        CancellationToken cancellationToken)
    {
        using HttpResponseMessage response = await _http
            .GetAsync(new Uri(endpoint), HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);

        if (!response.IsSuccessStatusCode)
        {
            return $"{endpoint} returned {(int)response.StatusCode}. Nothing was installed.";
        }

        // A redirect off the allowlist is a redirect off the allowlist. HttpClient follows them by
        // default, so the final address is re-checked — github.com hands every download to one of
        // its asset hosts, which is why those are on the list at all and why the list has to move
        // when GitHub moves them. It did, to release-assets.githubusercontent.com, and until 0.3.2
        // this line was where every fleet's auto-update stopped.
        // FAILS CLOSED. An address we cannot read is not an address we have checked, and this is
        // the last gate in front of executing whatever arrives — so "no final address" must refuse
        // rather than fall through. HttpClient always populates these in practice, but the
        // transport is an injectable seam, and a supply-chain control that a null silently skips is
        // not a control.
        string? finalAddress = response.RequestMessage?.RequestUri?.ToString();

        if (!PackageHosts.IsAllowed(finalAddress))
        {
            return PackageHosts.Refusal(finalAddress);
        }

        if (response.Content.Headers.ContentLength is > MaximumArchiveBytes)
        {
            return $"{endpoint} offered {response.Content.Headers.ContentLength} bytes, which is "
                + "larger than any agent package. Nothing was installed.";
        }

        await using FileStream file = File.Create(destination);
        await using Stream body = await response.Content.ReadAsStreamAsync(cancellationToken)
            .ConfigureAwait(false);

        byte[] buffer = new byte[81920];
        long total = 0;
        int read;

        while ((read = await body.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
        {
            total += read;

            if (total > MaximumArchiveBytes)
            {
                return $"{endpoint} is larger than any agent package. Nothing was installed.";
            }

            await file.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
        }

        return null;
    }

    private static string Digest(string path)
    {
        using FileStream stream = File.OpenRead(path);

        return Convert.ToHexStringLower(SHA256.HashData(stream));
    }

    /// <summary>
    /// Sets the executable bit, and never throws.
    /// </summary>
    /// <remarks>
    /// <b>It must not be able to fail a swap that has already landed.</b> Called after the move, a
    /// throw was caught as "the component was not replaced" — while the new binary was in fact in
    /// place. The swap mark was then never recorded, so the no-stacked-swap rule did not engage,
    /// and the next run replaced it again and overwrote the retained copy with an unproven binary:
    /// the exact hole that rule closed, reopened by another route. Every path that needs the bit
    /// has a check downstream that catches the consequence honestly — the probe for a staged
    /// binary, the other component's revert for an installed one — so swallowing here loses no
    /// signal.
    /// </remarks>
    private static void MakeExecutable(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            File.SetUnixFileMode(
                path,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
                | UnixFileMode.GroupRead | UnixFileMode.GroupExecute
                | UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // The move preserves the mode already set on the staged file, so this is belt to that
            // braces. If the bit really is missing, the binary will not run and the component that
            // is watching it will put the previous one back.
        }
    }

    /// <summary>Moves a file back, swallowing a second failure.</summary>
    /// <remarks>
    /// Reached only while already handling a failure, where there is nothing further to try and the
    /// caller's own message is the one worth reporting.
    /// </remarks>
    private static void TryMoveBack(string from, string to)
    {
        try
        {
            File.Move(from, to, overwrite: true);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // Nothing further to try.
        }
    }

    private static void TryDeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // A staging directory left behind is untidy, never harmful — the next swap prunes the
            // whole tree before it stages anything. It sits under the INSTALL directory, not the
            // state directory: a file about to become an installed binary has to be staged
            // somewhere exactly as protected as the binaries themselves.
        }
    }
}
