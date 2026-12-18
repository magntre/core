using Microsoft.EntityFrameworkCore;

namespace Magntre.Core.Persistence.Tests;

public class SchemaCatalogTests(ClonedDatabase database) : IClassFixture<ClonedDatabase>
{
    private const string Server = TestCluster.ServerRole;
    private const string Migrator = TestCluster.MigratorRole;

    [Fact]
    public async Task EveryTable_HasForcedRowLevelSecurityAndOneTenantPolicy()
    {
        var tables = await database.QueryAsync("""
            SELECT c.relname,
                   c.relrowsecurity,
                   c.relforcerowsecurity,
                   EXISTS (SELECT 1 FROM pg_attribute a
                           WHERE a.attrelid = c.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped),
                   (SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid),
                   (SELECT count(*) FROM pg_policy p
                    WHERE p.polrelid = c.oid AND p.polpermissive AND p.polcmd = '*' AND p.polroles = '{0}'
                      AND pg_get_expr(p.polqual, p.polrelid) = '(tenant_id = ( SELECT current_tenant_id() AS current_tenant_id))'
                      AND pg_get_expr(p.polwithcheck, p.polrelid) = '(tenant_id = ( SELECT current_tenant_id() AS current_tenant_id))')
            FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast') AND c.relkind IN ('r', 'p') AND c.relname <> '__EFMigrationsHistory'
            """);

        Assert.NotEmpty(tables);
        Assert.All(tables, table => Assert.Equal(new object[] { table[0]!, true, true, true, 1L, 1L }, table));
    }

    [Fact]
    public async Task NoFunction_IsSecurityDefiner() =>
        Assert.Empty(await database.ColumnAsync(
            "SELECT proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast') AND prosecdef"));

    [Fact]
    public async Task ServerRole_HasExactlyTheAllowedTablePrivileges()
    {
        var granted = await database.ColumnAsync("""
            SELECT c.relname || ':' || p.privilege
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            CROSS JOIN (VALUES ('SELECT'), ('INSERT'), ('UPDATE'), ('DELETE'), ('TRUNCATE'), ('REFERENCES'), ('TRIGGER'), ('MAINTAIN')) AS p(privilege)
            WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast') AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
              AND has_table_privilege('magntre_server', c.oid, p.privilege)
            UNION ALL
            SELECT c.relname || ':USAGE'
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast') AND c.relkind = 'S'
              AND CASE WHEN c.relkind = 'S' THEN has_sequence_privilege('magntre_server', c.oid, 'USAGE') ELSE false END
            ORDER BY 1
            """);

        Assert.Equal(["__EFMigrationsHistory:SELECT", "ledgers:INSERT", "ledgers:SELECT"], granted);
    }

    [Fact]
    public async Task ServerRole_HasNoColumnLevelGrants() =>
        Assert.Empty(await database.ColumnAsync("""
            SELECT c.relname || '.' || a.attname || ':' || p.privilege
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
            CROSS JOIN (VALUES ('SELECT'), ('INSERT'), ('UPDATE'), ('REFERENCES')) AS p(privilege)
            WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
              AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
              AND has_column_privilege('magntre_server', c.oid, a.attnum, p.privilege)
              AND NOT has_table_privilege('magntre_server', c.oid, p.privilege)
            """));

    [Fact]
    public async Task ServerRole_CanExecuteNoApplicationFunctionExceptTheTenantFunction()
    {
        var executable = await database.ColumnAsync("""
            SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast') AND has_function_privilege('magntre_server', p.oid, 'EXECUTE')
            """);

        Assert.Equal(["current_tenant_id"], executable);
    }

    [Fact]
    public async Task NoApplicationFunction_IsExecutableByPublic() =>
        Assert.Empty(await database.ColumnAsync("""
            SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
              AND (p.proacl IS NULL
                   OR EXISTS (SELECT 1 FROM aclexplode(p.proacl) a WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE'))
            """));

    [Fact]
    public async Task ServerRole_CannotChangeTheSchema()
    {
        var rights = await database.QueryAsync("""
            SELECT has_schema_privilege('magntre_server', 'public', 'CREATE'),
                   has_database_privilege('magntre_server', current_database(), 'CREATE'),
                   has_database_privilege('magntre_server', current_database(), 'TEMPORARY')
            """);

        Assert.Equal(new object[] { false, false, true }, rights.Single());
    }

    [Theory]
    [InlineData(Server)]
    [InlineData(Migrator)]
    public async Task Role_IsNotASuperuserAndCannotBypassRowLevelSecurity(string role)
    {
        var attributes = await database.QueryAsync(
            $"SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb FROM pg_roles WHERE rolname = '{role}'");

        Assert.Equal(new object[] { false, false, false, false }, attributes.Single());
    }

    [Fact]
    public async Task ServerRole_IsAMemberOfNoOtherRole()
    {
        Assert.Single(await database.ColumnAsync("SELECT rolname FROM pg_roles WHERE rolname = 'magntre_server'"));
        Assert.Empty(await database.ColumnAsync("""
            WITH RECURSIVE reached AS (
                SELECT oid FROM pg_roles WHERE rolname = 'magntre_server'
                UNION
                SELECT m.roleid FROM pg_auth_members m JOIN reached r ON m.member = r.oid)
            SELECT rolname FROM pg_roles WHERE oid IN (SELECT oid FROM reached) AND rolname <> 'magntre_server'
            """));
    }

    [Fact]
    public async Task ServerRole_OwnsNothing()
    {
        Assert.Single(await database.ColumnAsync("SELECT rolname FROM pg_roles WHERE rolname = 'magntre_server'"));
        var owned = await database.ColumnAsync("""
            WITH server AS (SELECT oid FROM pg_roles WHERE rolname = 'magntre_server')
            SELECT 'relation ' || relname FROM pg_class WHERE relowner IN (SELECT oid FROM server)
            UNION ALL SELECT 'function ' || proname FROM pg_proc WHERE proowner IN (SELECT oid FROM server)
            UNION ALL SELECT 'schema ' || nspname FROM pg_namespace WHERE nspowner IN (SELECT oid FROM server)
            UNION ALL SELECT 'database ' || datname FROM pg_database WHERE datdba IN (SELECT oid FROM server)
            """);

        Assert.Empty(owned);
    }

    [Fact]
    public async Task MigratorRole_OwnsEveryTable()
    {
        var owners = await database.QueryAsync("""
            SELECT c.relname, r.rolname FROM pg_class c
            JOIN pg_roles r ON r.oid = c.relowner
            WHERE c.relnamespace NOT IN (SELECT oid FROM pg_namespace WHERE nspname IN ('pg_catalog', 'information_schema', 'pg_toast'))
              AND c.relkind IN ('r', 'p')
            """);

        Assert.Contains(owners, owner => (string)owner[0]! == "ledgers");
        Assert.All(owners, owner => Assert.Equal(Migrator, (string)owner[1]!));
    }

    [Fact]
    public async Task ServerRole_CannotWriteTheMigrationHistory()
    {
        var cancel = TestContext.Current.CancellationToken;
        await using var context = database.Context(Server, tenant: null);

        var error = await Assert.ThrowsAsync<Npgsql.PostgresException>(() =>
            context.Database.ExecuteSqlRawAsync("DELETE FROM \"__EFMigrationsHistory\"", cancel));

        Assert.Equal("42501", error.SqlState);
        Assert.NotEmpty(await context.Database.GetAppliedMigrationsAsync(cancel));
    }
}
