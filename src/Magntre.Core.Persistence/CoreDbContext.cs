using Microsoft.EntityFrameworkCore;

namespace Magntre.Core.Persistence;

public sealed class CoreDbContext(DbContextOptions<CoreDbContext> options, TenantId? tenant)
    : DbContext(options)
{
    private static readonly TenantTransactionInterceptor Interceptor = new();

    public TenantId? Tenant { get; } = tenant;

    internal TenantId RequiredTenant =>
        Tenant ?? throw new InvalidOperationException("This context has no tenant.");

    public static DbContextOptions<CoreDbContext> CreateOptions(string connectionString) =>
        new DbContextOptionsBuilder<CoreDbContext>()
            .UseNpgsql(connectionString, npgsql => npgsql.SetPostgresVersion(19, 0))
            .AddInterceptors(Interceptor)
            .Options;

    protected override void OnModelCreating(ModelBuilder modelBuilder) =>
        modelBuilder.Entity<Ledger>(ledger =>
        {
            ledger.ToTable("ledgers");
            ledger.HasKey(row => new { row.TenantId, row.Id });
            ledger.Property(row => row.TenantId).HasColumnName("tenant_id");
            ledger.Property(row => row.Id).HasColumnName("id");
            ledger.Property(row => row.CreatedAt).HasColumnName("created_at");
            ledger.HasQueryFilter(row => row.TenantId == RequiredTenant.Value);
        });
}
