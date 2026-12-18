using Npgsql;

namespace Magntre.Core.Persistence.Tests;

public sealed class ClonedDatabase(TestCluster cluster) : IAsyncLifetime
{
    private string name = "";

    public async ValueTask InitializeAsync() => name = await cluster.CreateDatabaseAsync(TestContext.Current.CancellationToken);

    public async ValueTask DisposeAsync() => await cluster.DropDatabaseAsync(name);

    public string ConnectionString(string? role = null) => cluster.ConnectionString(name, role);

    public CoreDbContext Context(string? role, TenantId? tenant) =>
        new(CoreDbContext.CreateOptions(ConnectionString(role)), tenant);

    public async Task<NpgsqlConnection> OpenAsync(string? role = null)
    {
        var connection = new NpgsqlConnection(ConnectionString(role));
        await connection.OpenAsync(TestContext.Current.CancellationToken);
        return connection;
    }

    public async Task<List<object?[]>> QueryAsync(string sql, string? role = null)
    {
        var cancel = TestContext.Current.CancellationToken;
        await using var connection = await OpenAsync(role);
        await using var command = new NpgsqlCommand(sql, connection);
        await using var reader = await command.ExecuteReaderAsync(cancel);
        var rows = new List<object?[]>();
        while (await reader.ReadAsync(cancel))
        {
            var row = new object[reader.FieldCount];
            reader.GetValues(row);
            rows.Add(row.Select(value => value is DBNull ? null : value).ToArray());
        }

        return rows;
    }

    public async Task<List<string>> ColumnAsync(string sql, string? role = null) =>
        (await QueryAsync(sql, role)).Select(row => (string)row[0]!).ToList();

    public async Task<long> ExecuteAsync(
        string sql,
        string role,
        TenantId? tenant,
        params (string Name, object Value)[] parameters)
    {
        var cancel = TestContext.Current.CancellationToken;
        await using var connection = await OpenAsync(role);
        await using var transaction = await connection.BeginTransactionAsync(cancel);
        if (tenant is not null)
        {
            await using var setting = new NpgsqlCommand("SELECT set_config('app.tenant_id', @tenant, true)", connection, transaction);
            setting.Parameters.AddWithValue("tenant", tenant.ToString());
            await setting.ExecuteNonQueryAsync(cancel);
        }

        await using var command = new NpgsqlCommand(sql, connection, transaction);
        foreach (var (parameterName, value) in parameters)
        {
            command.Parameters.AddWithValue(parameterName, value);
        }

        var affected = await command.ExecuteNonQueryAsync(cancel);
        await transaction.CommitAsync(cancel);
        return affected;
    }
}
