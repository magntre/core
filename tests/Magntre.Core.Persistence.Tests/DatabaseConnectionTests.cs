using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace Magntre.Core.Persistence.Tests;

public class DatabaseConnectionTests
{
    private const string ConnectionVariable = "MAGNTRE_TEST_DATABASE";

    [Fact]
    public async Task Connection_ReachesPostgres19()
    {
        var connectionString = Environment.GetEnvironmentVariable(ConnectionVariable);
        Assert.False(
            string.IsNullOrWhiteSpace(connectionString),
            $"{ConnectionVariable} is not set. Run the database tests with ./dev dotnet-db.");
        var options = new DbContextOptionsBuilder<CoreDbContext>().UseNpgsql(connectionString).Options;
        await using var context = new CoreDbContext(options, tenant: null);
        var connection = (NpgsqlConnection)context.Database.GetDbConnection();

        await connection.OpenAsync(TestContext.Current.CancellationToken);

        Assert.Equal(19, connection.PostgreSqlVersion.Major);
    }
}
