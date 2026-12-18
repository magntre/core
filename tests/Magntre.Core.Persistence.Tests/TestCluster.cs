using Microsoft.EntityFrameworkCore;
using Npgsql;

[assembly: AssemblyFixture(typeof(Magntre.Core.Persistence.Tests.TestCluster))]

namespace Magntre.Core.Persistence.Tests;

public sealed class TestCluster : IAsyncDisposable
{
    public const string MigratorRole = "magntre_migrator";
    public const string ServerRole = "magntre_server";
    private const string ConnectionVariable = "MAGNTRE_TEST_DATABASE";

    private readonly string template = $"magntre_template_{Guid.NewGuid():N}";
    private readonly SemaphoreSlim cloning = new(1);
    private readonly Lazy<Task> prepared;
    private NpgsqlConnectionStringBuilder admin = new();

    public TestCluster() => prepared = new Lazy<Task>(PrepareAsync);

    public Task EnsureReadyAsync() => prepared.Value;

    public async ValueTask DisposeAsync()
    {
        if (prepared.IsValueCreated && prepared.Value.IsCompletedSuccessfully)
        {
            await ExecuteAsync($"DROP DATABASE IF EXISTS \"{template}\" WITH (FORCE)", CancellationToken.None);
        }

        cloning.Dispose();
    }

    public string ConnectionString(string database, string? role = null) =>
        new NpgsqlConnectionStringBuilder(admin.ConnectionString)
        {
            Database = database,
            Username = role ?? admin.Username,
        }.ConnectionString;

    public async Task<string> CreateDatabaseAsync(CancellationToken cancellationToken)
    {
        await EnsureReadyAsync();
        var name = $"magntre_test_{Guid.NewGuid():N}";
        await cloning.WaitAsync(cancellationToken);
        try
        {
            await ExecuteAsync($"CREATE DATABASE \"{name}\" TEMPLATE \"{template}\" OWNER {MigratorRole}", cancellationToken);
        }
        finally
        {
            cloning.Release();
        }

        return name;
    }

    public Task DropDatabaseAsync(string name) =>
        ExecuteAsync($"DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)", CancellationToken.None);

    private async Task PrepareAsync()
    {
        var cancel = TestContext.Current.CancellationToken;
        var connectionString = Environment.GetEnvironmentVariable(ConnectionVariable);
        Assert.False(
            string.IsNullOrWhiteSpace(connectionString),
            $"{ConnectionVariable} is not set. Run the database tests with ./dev dotnet-db.");
        admin = new NpgsqlConnectionStringBuilder(connectionString);
        foreach (var role in new[] { MigratorRole, ServerRole })
        {
            await ExecuteAsync($"""
                DO $$ BEGIN
                    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{role}') THEN
                        CREATE ROLE {role} LOGIN;
                    END IF;
                END $$
                """, cancel);
        }

        await ExecuteAsync($"CREATE DATABASE \"{template}\" OWNER {MigratorRole}", cancel);
        await using var context = new CoreDbContext(
            CoreDbContext.CreateOptions(
                new NpgsqlConnectionStringBuilder(ConnectionString(template, MigratorRole)) { Pooling = false }.ConnectionString),
            tenant: null);
        await context.Database.MigrateAsync(cancel);
    }

    private async Task ExecuteAsync(string sql, CancellationToken cancellationToken)
    {
        await using var connection = new NpgsqlConnection(ConnectionString("postgres"));
        await connection.OpenAsync(cancellationToken);
        await using var command = new NpgsqlCommand(sql, connection);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }
}
