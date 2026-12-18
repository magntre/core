using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace Magntre.Core.Persistence.Tests;

public class TenantIsolationTests(ClonedDatabase database) : IClassFixture<ClonedDatabase>
{
    private const string MissingSetting = "app.tenant_id is not set";
    private const string InsufficientPrivilege = "42501";

    private readonly TenantId tenantA = new(Guid.NewGuid());
    private readonly TenantId tenantB = new(Guid.NewGuid());

    [Fact]
    public async Task QueryFilterAlone_OnASuperuserConnection_HidesAnotherTenantsLedger()
    {
        var cancel = TestContext.Current.CancellationToken;
        var superuser = await database.QueryAsync("SELECT rolsuper FROM pg_roles WHERE rolname = current_user");
        Assert.True((bool)superuser.Single()[0]!);
        var ownLedger = await CreateLedgerAsync(null, tenantA);
        var otherLedger = await CreateLedgerAsync(null, tenantB);
        await using var context = database.Context(null, tenantA);
        var store = new LedgerStore(context, TimeProvider.System);

        Assert.NotNull(await store.FindAsync(ownLedger, cancel));
        Assert.Null(await store.FindAsync(otherLedger, cancel));
    }

    [Fact]
    public async Task BothLayers_AsTheServerRole_HideAnotherTenantsLedgerFromTheStore()
    {
        var cancel = TestContext.Current.CancellationToken;
        var ownLedger = await CreateLedgerAsync(TestCluster.ServerRole, tenantA);
        var otherLedger = await CreateLedgerAsync(TestCluster.ServerRole, tenantB);
        await using var context = database.Context(TestCluster.ServerRole, tenantA);
        var store = new LedgerStore(context, TimeProvider.System);

        Assert.NotNull(await store.FindAsync(ownLedger, cancel));
        Assert.Null(await store.FindAsync(otherLedger, cancel));
    }

    [Fact]
    public async Task RowLevelSecurityAlone_WithTheQueryFilterIgnored_HidesAnotherTenantsLedgers()
    {
        var cancel = TestContext.Current.CancellationToken;
        await CreateLedgerAsync(TestCluster.ServerRole, tenantA);
        await CreateLedgerAsync(TestCluster.ServerRole, tenantB);
        await using var context = database.Context(TestCluster.ServerRole, tenantA);
        await using var transaction = await context.Database.BeginTransactionAsync(cancel);

        var tenants = await context.Set<Ledger>().IgnoreQueryFilters().Select(row => row.TenantId).Distinct().ToListAsync(cancel);

        Assert.Equal([tenantA.Value], tenants);
    }

    [Fact]
    public async Task SaveChanges_OfOneStatementWithoutATransaction_Raises()
    {
        await using var context = database.Context(TestCluster.ServerRole, tenantA);
        context.Set<Ledger>().Add(NewLedger(tenantA));

        var error = await Assert.ThrowsAsync<DbUpdateException>(() =>
            context.SaveChangesAsync(TestContext.Current.CancellationToken));

        Assert.Contains(MissingSetting, error.InnerException?.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SaveChanges_OfSeveralStatementsWithoutATransaction_StillCarriesTheTenant()
    {
        await using var context = database.Context(TestCluster.ServerRole, tenantA);
        context.Set<Ledger>().AddRange(NewLedger(tenantA), NewLedger(tenantA));

        Assert.Equal(2, await context.SaveChangesAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task SaveChanges_OfAnotherTenantsLedger_IsRejectedByTheDatabase()
    {
        var cancel = TestContext.Current.CancellationToken;
        await using var context = database.Context(TestCluster.ServerRole, tenantA);
        await using var transaction = await context.Database.BeginTransactionAsync(cancel);
        context.Set<Ledger>().Add(NewLedger(tenantB));

        var error = await Assert.ThrowsAsync<DbUpdateException>(() => context.SaveChangesAsync(cancel));

        var inner = Assert.IsType<PostgresException>(error.InnerException);
        Assert.Equal(InsufficientPrivilege, inner.SqlState);
        Assert.Contains("row-level security", inner.MessageText, StringComparison.Ordinal);
    }

    [Fact]
    public void SynchronousTransaction_StillCarriesTheTenant()
    {
        using var context = database.Context(TestCluster.ServerRole, tenantA);
        using var transaction = context.Database.BeginTransaction();
        context.Set<Ledger>().Add(NewLedger(tenantA));

        Assert.Equal(1, context.SaveChanges());
        transaction.Commit();
    }

    [Theory]
    [InlineData(TestCluster.MigratorRole)]
    [InlineData(TestCluster.ServerRole)]
    public async Task Query_WithNoTenantSetting_Raises(string role)
    {
        var cancel = TestContext.Current.CancellationToken;
        await CreateLedgerAsync(TestCluster.ServerRole, tenantA);
        await using var connection = await database.OpenAsync(role);
        await using var command = new NpgsqlCommand("SELECT count(*) FROM ledgers", connection);

        var error = await Assert.ThrowsAsync<PostgresException>(() => command.ExecuteScalarAsync(cancel));

        Assert.Contains(MissingSetting, error.MessageText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ContextQuery_OutsideATransaction_Raises()
    {
        await CreateLedgerAsync(TestCluster.ServerRole, tenantA);
        await using var context = database.Context(TestCluster.ServerRole, tenantA);

        var error = await Assert.ThrowsAsync<PostgresException>(() =>
            context.Set<Ledger>().ToListAsync(TestContext.Current.CancellationToken));

        Assert.Contains(MissingSetting, error.MessageText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Owner_ReadsOnlyTheTenantsRows()
    {
        var cancel = TestContext.Current.CancellationToken;
        await CreateLedgerAsync(TestCluster.ServerRole, tenantA);
        await CreateLedgerAsync(TestCluster.ServerRole, tenantB);
        await using var connection = await database.OpenAsync(TestCluster.MigratorRole);
        await using var transaction = await connection.BeginTransactionAsync(cancel);
        await using var setting = new NpgsqlCommand("SELECT set_config('app.tenant_id', @tenant, true)", connection, transaction);
        setting.Parameters.AddWithValue("tenant", tenantA.ToString());
        await setting.ExecuteNonQueryAsync(cancel);
        await using var count = new NpgsqlCommand("SELECT count(*) FROM ledgers", connection, transaction);

        Assert.Equal(1L, await count.ExecuteScalarAsync(cancel));
    }

    [Theory]
    [InlineData(TestCluster.MigratorRole)]
    [InlineData(TestCluster.ServerRole)]
    public async Task Insert_ForAnotherTenant_IsRejected(string role)
    {
        var error = await Assert.ThrowsAsync<PostgresException>(() => database.ExecuteAsync(
            "INSERT INTO ledgers (tenant_id, id, created_at) VALUES (@other, @id, now())",
            role,
            tenantA,
            ("other", tenantB.Value),
            ("id", Guid.NewGuid())));

        Assert.Equal(InsufficientPrivilege, error.SqlState);
        Assert.Contains("row-level security", error.MessageText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Update_MovingARowToAnotherTenant_IsRejected()
    {
        await CreateLedgerAsync(TestCluster.ServerRole, tenantA);

        var error = await Assert.ThrowsAsync<PostgresException>(() => database.ExecuteAsync(
            "UPDATE ledgers SET tenant_id = @other WHERE tenant_id = @own",
            TestCluster.MigratorRole,
            tenantA,
            ("other", tenantB.Value),
            ("own", tenantA.Value)));

        Assert.Equal(InsufficientPrivilege, error.SqlState);
    }

    [Fact]
    public async Task Query_WithAnEmptyTenantSetting_Raises()
    {
        var cancel = TestContext.Current.CancellationToken;
        await CreateLedgerAsync(TestCluster.ServerRole, tenantA);
        await using var connection = await database.OpenAsync(TestCluster.ServerRole);
        await using var transaction = await connection.BeginTransactionAsync(cancel);
        await using var setting = new NpgsqlCommand("SELECT set_config('app.tenant_id', '', true)", connection, transaction);
        await setting.ExecuteNonQueryAsync(cancel);
        await using var count = new NpgsqlCommand("SELECT count(*) FROM ledgers", connection, transaction);

        var error = await Assert.ThrowsAsync<PostgresException>(() => count.ExecuteScalarAsync(cancel));

        Assert.Contains(MissingSetting, error.MessageText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Ledger_IdIsUniquePerTenant_NotAcrossTenants()
    {
        var shared = Guid.NewGuid();
        const string Sql = "INSERT INTO ledgers (tenant_id, id, created_at) VALUES (@tenant, @id, now())";

        await database.ExecuteAsync(Sql, TestCluster.MigratorRole, tenantA, ("tenant", tenantA.Value), ("id", shared));
        await database.ExecuteAsync(Sql, TestCluster.MigratorRole, tenantB, ("tenant", tenantB.Value), ("id", shared));
        var duplicate = await Assert.ThrowsAsync<PostgresException>(() =>
            database.ExecuteAsync(Sql, TestCluster.MigratorRole, tenantA, ("tenant", tenantA.Value), ("id", shared)));

        Assert.Equal("23505", duplicate.SqlState);
    }

    [Theory]
    [InlineData("UPDATE ledgers SET created_at = now()")]
    [InlineData("DELETE FROM ledgers")]
    public async Task UpdateOrDelete_WithNoTenantSetting_Raises(string sql)
    {
        await CreateLedgerAsync(TestCluster.ServerRole, tenantA);

        var error = await Assert.ThrowsAsync<PostgresException>(() =>
            database.ExecuteAsync(sql, TestCluster.MigratorRole, tenant: null));

        Assert.Contains(MissingSetting, error.MessageText, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("UPDATE ledgers SET created_at = now() WHERE tenant_id = @target")]
    [InlineData("DELETE FROM ledgers WHERE tenant_id = @target")]
    public async Task UpdateOrDelete_OfAnotherTenantsRows_ChangesNothing(string sql)
    {
        await CreateLedgerAsync(TestCluster.ServerRole, tenantA);
        await CreateLedgerAsync(TestCluster.ServerRole, tenantB);

        var otherTenants = await database.ExecuteAsync(
            sql, TestCluster.MigratorRole, tenantA, ("target", tenantB.Value));
        var ownTenant = await database.ExecuteAsync(
            sql, TestCluster.MigratorRole, tenantA, ("target", tenantA.Value));

        Assert.Equal(0, otherTenants);
        Assert.Equal(1, ownTenant);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task PooledConnection_ReusedAfterATransaction_DoesNotCarryTheTenant(bool commit)
    {
        var cancel = TestContext.Current.CancellationToken;
        var connectionString = new NpgsqlConnectionStringBuilder(database.ConnectionString(TestCluster.ServerRole))
        {
            Pooling = true,
            MaxPoolSize = 1,
            ApplicationName = $"reuse-{Guid.NewGuid():N}",
        }.ConnectionString;
        int firstBackend;
        await using (var context = new CoreDbContext(CoreDbContext.CreateOptions(connectionString), tenantA))
        {
            await using var transaction = await context.Database.BeginTransactionAsync(cancel);
            var inside = await context.Database
                .SqlQuery<string>($"SELECT current_setting('app.tenant_id', true) AS \"Value\"")
                .SingleAsync(cancel);
            firstBackend = await context.Database
                .SqlQuery<int>($"SELECT pg_backend_pid() AS \"Value\"")
                .SingleAsync(cancel);
            if (commit)
            {
                await transaction.CommitAsync(cancel);
            }
            else
            {
                await transaction.RollbackAsync(cancel);
            }

            Assert.Equal(tenantA.ToString(), inside);
        }

        await CreateLedgerAsync(TestCluster.ServerRole, tenantA);
        await using var second = new NpgsqlConnection(connectionString);
        await second.OpenAsync(cancel);

        Assert.Equal(firstBackend, (int)(await ScalarAsync(second, "SELECT pg_backend_pid()", cancel))!);
        Assert.True(await ScalarAsync(second, "SELECT current_setting('app.tenant_id', true)", cancel) is null or DBNull or "");
        var error = await Assert.ThrowsAsync<PostgresException>(() => ScalarAsync(second, "SELECT count(*) FROM ledgers", cancel));
        Assert.Contains(MissingSetting, error.MessageText, StringComparison.Ordinal);
    }

    private static async Task<object?> ScalarAsync(NpgsqlConnection connection, string sql, CancellationToken cancellationToken)
    {
        await using var command = new NpgsqlCommand(sql, connection);
        return await command.ExecuteScalarAsync(cancellationToken);
    }

    private static Ledger NewLedger(TenantId tenant) =>
        new() { TenantId = tenant.Value, Id = Guid.NewGuid(), CreatedAt = DateTimeOffset.UtcNow };

    private async Task<LedgerId> CreateLedgerAsync(string? role, TenantId tenant)
    {
        await using var context = database.Context(role, tenant);
        return await new LedgerStore(context, TimeProvider.System).CreateAsync(TestContext.Current.CancellationToken);
    }
}
