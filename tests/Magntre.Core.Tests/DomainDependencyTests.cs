using System.Text.Json;

namespace Magntre.Core.Tests;

public class DomainDependencyTests
{
    [Fact]
    public void TheDomainProjectHasNoPackageAndNoProjectDependency() =>
        Assert.Empty(Dependencies("src/Magntre.Core/packages.lock.json"));

    [Fact]
    public void TheCheck_SeesThePackagesOfThePersistenceProject() =>
        Assert.Contains(
            Dependencies("src/Magntre.Core.Persistence/packages.lock.json"),
            dependency => dependency.Name == "Microsoft.EntityFrameworkCore" && dependency.Type == "Direct");

    [Fact]
    public void TheCheck_SeesAProjectDependency() =>
        Assert.Contains(
            Dependencies("tests/Magntre.Core.Persistence.Tests/packages.lock.json"),
            dependency => dependency.Type == "Project");

    private static List<(string Name, string? Type)> Dependencies(string lockFile)
    {
        using var document = JsonDocument.Parse(File.ReadAllText(Path.Combine(RepositoryRoot(), lockFile)));

        return document.RootElement.GetProperty("dependencies").EnumerateObject()
            .SelectMany(framework => framework.Value.EnumerateObject())
            .Select(package => (package.Name, package.Value.GetProperty("type").GetString()))
            .ToList();
    }

    private static string RepositoryRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "Magntre.Core.slnx")))
        {
            directory = directory.Parent;
        }

        return directory?.FullName ?? throw new InvalidOperationException("Magntre.Core.slnx was not found above the test output.");
    }
}
