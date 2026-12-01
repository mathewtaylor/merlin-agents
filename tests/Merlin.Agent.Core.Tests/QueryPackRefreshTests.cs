using Merlin.Agent.Core.Contracts;
using Merlin.Agent.Core.Update;
using Xunit;

namespace Merlin.Agent.Core.Tests;

/// <summary>
/// Tests for refreshing <c>queries/</c> when the agent is replaced.
/// </summary>
/// <remarks>
/// <b>Every failure case must end with the <c>queries/</c> the machine already had, whole.</b> The
/// agent refuses to collect on a manifest it cannot read, so a half-written pack silences a machine
/// that was reporting — strictly worse than the stale pack the refresh exists to replace.
/// </remarks>
public sealed class QueryPackRefreshTests
{
    private const string Version = "0.9.9";

    [Fact]
    public async Task ReplacingTheAgentRefreshesAllThreePacksAndRetainsTheOldOnes()
    {
        using UpdateTestKit kit = new();

        kit.PlaceComponent(AgentComponent.Agent, "old agent");
        UpdateTestKit.PlaceQueries(kit.Layout.QueriesDirectory, "old");

        byte[] archive = UpdateTestKit.BuildArchiveWith(CompletePackage("./"));

        SwapResult result = await SwapAgent(kit, archive);

        Assert.Equal(AgentUpdateOutcome.Succeeded, result.Outcome);
        Assert.Contains("query packs were refreshed", result.Detail, StringComparison.Ordinal);
        Assert.Equal("new agent", File.ReadAllText(kit.Layout.PathOf(AgentComponent.Agent)));
        AssertPacks(kit.Layout.QueriesDirectory, "new");
        AssertPacks(kit.Layout.PreviousQueriesDirectory, "old");
    }

    [Fact]
    public async Task AWindowsZipRefreshesThePacksToo()
    {
        using UpdateTestKit kit = new();

        kit.PlaceComponent(AgentComponent.Agent, "old agent");
        UpdateTestKit.PlaceQueries(kit.Layout.QueriesDirectory, "old");

        // Backslash separators, as Windows PowerShell's Compress-Archive has written them.
        byte[] archive = UpdateTestKit.BuildZipArchiveWith(
            (InstallLayout.FileName(AgentComponent.Agent), "new agent"),
            (InstallLayout.FileName(AgentComponent.Updater), "new updater"),
            ("queries\\linux.json", UpdateTestKit.Manifest("new")),
            ("queries\\macos.json", UpdateTestKit.Manifest("new")),
            ("queries\\windows.json", UpdateTestKit.Manifest("new")));

        SwapResult result = await SwapAgent(kit, archive);

        Assert.Equal(AgentUpdateOutcome.Succeeded, result.Outcome);
        AssertPacks(kit.Layout.QueriesDirectory, "new");
    }

    [Fact]
    public async Task AMachineWithNoPacksGetsThem()
    {
        using UpdateTestKit kit = new();

        kit.PlaceComponent(AgentComponent.Agent, "old agent");

        SwapResult result = await SwapAgent(kit, UpdateTestKit.BuildArchiveWith(CompletePackage("./")));

        Assert.Equal(AgentUpdateOutcome.Succeeded, result.Outcome);
        AssertPacks(kit.Layout.QueriesDirectory, "new");
        Assert.False(Directory.Exists(kit.Layout.PreviousQueriesDirectory));
    }

    [Fact]
    public async Task APartialPackReplacesTheBinaryButLeavesTheOldPacksWhole()
    {
        using UpdateTestKit kit = new();

        kit.PlaceComponent(AgentComponent.Agent, "old agent");
        UpdateTestKit.PlaceQueries(kit.Layout.QueriesDirectory, "old");

        byte[] archive = UpdateTestKit.BuildArchiveWith(
            ("./" + InstallLayout.FileName(AgentComponent.Agent), "new agent"),
            ("./queries/linux.json", UpdateTestKit.Manifest("new")),
            ("./queries/macos.json", UpdateTestKit.Manifest("new")));

        SwapResult result = await SwapAgent(kit, archive);

        Assert.Equal(AgentUpdateOutcome.Succeeded, result.Outcome);
        Assert.Contains("incomplete or unreadable", result.Detail, StringComparison.Ordinal);
        Assert.Equal("new agent", File.ReadAllText(kit.Layout.PathOf(AgentComponent.Agent)));
        AssertPacks(kit.Layout.QueriesDirectory, "old");
        Assert.False(Directory.Exists(kit.Layout.PreviousQueriesDirectory));
    }

    [Fact]
    public async Task AManifestThatDoesNotParseLeavesTheOldPacksWhole()
    {
        using UpdateTestKit kit = new();

        kit.PlaceComponent(AgentComponent.Agent, "old agent");
        UpdateTestKit.PlaceQueries(kit.Layout.QueriesDirectory, "old");

        byte[] archive = UpdateTestKit.BuildArchiveWith(
            ("./" + InstallLayout.FileName(AgentComponent.Agent), "new agent"),
            ("./queries/linux.json", UpdateTestKit.Manifest("new")),
            ("./queries/macos.json", "{ \"queries\": { trunc"),
            ("./queries/windows.json", UpdateTestKit.Manifest("new")));

        SwapResult result = await SwapAgent(kit, archive);

        Assert.Equal(AgentUpdateOutcome.Succeeded, result.Outcome);
        AssertPacks(kit.Layout.QueriesDirectory, "old");
    }

    [Fact]
    public async Task APackageWithNoPacksLeavesTheInstalledOnes()
    {
        using UpdateTestKit kit = new();

        kit.PlaceComponent(AgentComponent.Agent, "old agent");
        UpdateTestKit.PlaceQueries(kit.Layout.QueriesDirectory, "old");

        SwapResult result = await SwapAgent(kit, UpdateTestKit.BuildAgentOnlyArchive("new agent"));

        Assert.Equal(AgentUpdateOutcome.Succeeded, result.Outcome);
        Assert.Contains("carries no query packs", result.Detail, StringComparison.Ordinal);
        AssertPacks(kit.Layout.QueriesDirectory, "old");
    }

    [Fact]
    public async Task AnExtractionThatFailsMidwayChangesNothing()
    {
        using UpdateTestKit kit = new();

        kit.PlaceComponent(AgentComponent.Agent, "old agent");
        UpdateTestKit.PlaceQueries(kit.Layout.QueriesDirectory, "old");

        // The packs come first and are written to staging; the entry cap then trips. The binary
        // and the live packs must both be exactly as they were.
        List<(string Name, string Contents)> entries = [.. CompletePackage("./")];

        for (int i = 0; i < 520; i++)
        {
            entries.Add(($"./filler/{i}", string.Empty));
        }

        SwapResult result = await SwapAgent(kit, UpdateTestKit.BuildArchiveWith([.. entries]));

        Assert.Equal(AgentUpdateOutcome.Failed, result.Outcome);
        Assert.Equal("old agent", File.ReadAllText(kit.Layout.PathOf(AgentComponent.Agent)));
        AssertPacks(kit.Layout.QueriesDirectory, "old");
        Assert.False(Directory.Exists(kit.Layout.PreviousQueriesDirectory));
        Assert.False(Directory.Exists(kit.Layout.StagingDirectory)
            && Directory.EnumerateFileSystemEntries(kit.Layout.StagingDirectory).Any());
    }

    [Fact]
    public async Task ARenameThatFailsPutsNothingHalfInPlace()
    {
        using UpdateTestKit kit = new();

        kit.PlaceComponent(AgentComponent.Agent, "old agent");
        UpdateTestKit.PlaceQueries(kit.Layout.QueriesDirectory, "old");

        // A FILE where the retained directory goes: the move aside cannot land, on any platform.
        File.WriteAllText(kit.Layout.PreviousQueriesDirectory, "in the way");

        SwapResult result = await SwapAgent(kit, UpdateTestKit.BuildArchiveWith(CompletePackage("./")));

        // The binary landed and was recorded, so the swap still succeeds — reporting Failed would
        // have the next run replace a working binary again.
        Assert.Equal(AgentUpdateOutcome.Succeeded, result.Outcome);
        Assert.Contains("not refreshed", result.Detail, StringComparison.Ordinal);
        AssertPacks(kit.Layout.QueriesDirectory, "old");
    }

    [Fact]
    public async Task ReplacingTheUpdaterNeverTouchesThePacks()
    {
        using UpdateTestKit kit = new();

        kit.PlaceComponent(AgentComponent.Updater, "old updater");
        UpdateTestKit.PlaceQueries(kit.Layout.QueriesDirectory, "old");

        byte[] archive = UpdateTestKit.BuildArchiveWith(CompletePackage("./"));
        using HttpClient http = UpdateTestKit.Serving(archive);

        ComponentSwapper swapper = new(
            AgentComponent.Agent, kit.Layout, http, UpdateTestKit.ProbeReporting(Version), _ => { });

        SwapResult result = await swapper.SwapAsync(
            AgentComponent.Updater, Version, UpdateTestKit.AllowedEndpoint, UpdateTestKit.Digest(archive));

        Assert.Equal(AgentUpdateOutcome.Succeeded, result.Outcome);
        AssertPacks(kit.Layout.QueriesDirectory, "old");
        Assert.False(Directory.Exists(kit.Layout.PreviousQueriesDirectory));
    }

    [Fact]
    public void RestoringTheAgentRestoresItsPacks()
    {
        using UpdateTestKit kit = new();

        kit.PlaceComponent(AgentComponent.Agent, "broken agent");
        File.WriteAllText(kit.Layout.PreviousPathOf(AgentComponent.Agent), "old agent");
        UpdateTestKit.PlaceQueries(kit.Layout.QueriesDirectory, "new");
        UpdateTestKit.PlaceQueries(kit.Layout.PreviousQueriesDirectory, "old");

        using HttpClient http = UpdateTestKit.Serving([]);

        ComponentSwapper swapper = new(
            AgentComponent.Updater, kit.Layout, http, UpdateTestKit.ProbeReporting("0.5.0"), _ => { });

        SwapResult result = swapper.Restore(AgentComponent.Agent);

        Assert.Equal(AgentUpdateOutcome.Reverted, result.Outcome);
        Assert.Equal("old agent", File.ReadAllText(kit.Layout.PathOf(AgentComponent.Agent)));
        AssertPacks(kit.Layout.QueriesDirectory, "old");
        AssertPacks(kit.Layout.QueriesDirectory + ".failed", "new");
        Assert.False(Directory.Exists(kit.Layout.PreviousQueriesDirectory));
    }

    [Fact]
    public void OnlyTheThreeManifestsAreExtractedWhateverElseIsNamedLikeThem()
    {
        using UpdateTestKit kit = new();

        byte[] archive = UpdateTestKit.BuildArchiveWith(
            [.. CompletePackage("./"),
            ("./queries/evil.json", "{}"),
            ("./nested/queries/linux.json", "{}"),
            ("./queries/../linux.json", "{}")]);

        string path = Path.Combine(kit.InstallDirectory, "pkg");
        File.WriteAllBytes(path, archive);

        string target = Path.Combine(kit.InstallDirectory, "out");

        Assert.Equal(QueryPackExtraction.Complete, PackageArchive.ExtractQueryPacks(path, target));
        Assert.Equal(
            ["linux.json", "macos.json", "windows.json"],
            Directory.EnumerateFiles(target).Select(Path.GetFileName).Order(StringComparer.Ordinal));
        AssertPacks(target, "new");
    }

    private static (string Name, string Contents)[] CompletePackage(string prefix) =>
    [
        (prefix + InstallLayout.FileName(AgentComponent.Agent), "new agent"),
        (prefix + InstallLayout.FileName(AgentComponent.Updater), "new updater"),
        (prefix + "queries/linux.json", UpdateTestKit.Manifest("new")),
        (prefix + "queries/macos.json", UpdateTestKit.Manifest("new")),
        (prefix + "queries/windows.json", UpdateTestKit.Manifest("new")),
    ];

    private static async Task<SwapResult> SwapAgent(UpdateTestKit kit, byte[] archive)
    {
        using HttpClient http = UpdateTestKit.Serving(archive);

        ComponentSwapper swapper = new(
            AgentComponent.Updater, kit.Layout, http, UpdateTestKit.ProbeReporting(Version), _ => { });

        return await swapper.SwapAsync(
            AgentComponent.Agent, Version, UpdateTestKit.AllowedEndpoint, UpdateTestKit.Digest(archive));
    }

    private static void AssertPacks(string directory, string marker)
    {
        foreach (string name in PackageArchive.QueryPackFileNames)
        {
            Assert.Equal(UpdateTestKit.Manifest(marker), File.ReadAllText(Path.Combine(directory, name)));
        }
    }
}
