using Microsoft.EntityFrameworkCore.Design;

namespace Magntre.Core.Persistence;

public sealed class CoreDbContextFactory : IDesignTimeDbContextFactory<CoreDbContext>
{
    public CoreDbContext CreateDbContext(string[] args) =>
        new(CoreDbContext.CreateOptions("Host=design-time-only"), tenant: null);
}
