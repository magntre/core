using System.Data.Common;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace Magntre.Core.Persistence;

internal sealed class TenantTransactionInterceptor : DbTransactionInterceptor
{
    private const string Sql = "SELECT set_config('app.tenant_id', @tenant, true)";

    public override DbTransaction TransactionStarted(
        DbConnection connection,
        TransactionEndEventData eventData,
        DbTransaction result)
    {
        if (eventData.Context is CoreDbContext { Tenant: { } tenant })
        {
            using var command = SetTenant(connection, result, tenant);
            command.ExecuteNonQuery();
        }

        return result;
    }

    public override async ValueTask<DbTransaction> TransactionStartedAsync(
        DbConnection connection,
        TransactionEndEventData eventData,
        DbTransaction result,
        CancellationToken cancellationToken = default)
    {
        if (eventData.Context is CoreDbContext { Tenant: { } tenant })
        {
            await using var command = SetTenant(connection, result, tenant);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        return result;
    }

    private static DbCommand SetTenant(DbConnection connection, DbTransaction transaction, TenantId tenant)
    {
        var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = Sql;
        var parameter = command.CreateParameter();
        parameter.ParameterName = "tenant";
        parameter.Value = tenant.ToString();
        command.Parameters.Add(parameter);
        return command;
    }
}
