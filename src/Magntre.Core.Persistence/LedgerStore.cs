using Microsoft.EntityFrameworkCore;

namespace Magntre.Core.Persistence;

public sealed class LedgerStore(CoreDbContext context, TimeProvider time)
{
    public async Task<LedgerId> CreateAsync(CancellationToken cancellationToken)
    {
        var ledger = new Ledger { TenantId = context.RequiredTenant.Value, Id = Guid.NewGuid(), CreatedAt = time.GetUtcNow() };
        await using var transaction = await context.Database.BeginTransactionAsync(cancellationToken);
        context.Set<Ledger>().Add(ledger);
        await context.SaveChangesAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return new LedgerId(ledger.Id);
    }

    public async Task<LedgerInfo?> FindAsync(LedgerId id, CancellationToken cancellationToken)
    {
        await using var transaction = await context.Database.BeginTransactionAsync(cancellationToken);
        var ledger = await context.Set<Ledger>().AsNoTracking().SingleOrDefaultAsync(row => row.Id == id.Value, cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return ledger is null ? null : new LedgerInfo(new LedgerId(ledger.Id), ledger.CreatedAt);
    }
}
