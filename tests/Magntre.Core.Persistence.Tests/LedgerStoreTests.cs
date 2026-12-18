namespace Magntre.Core.Persistence.Tests;

public class LedgerStoreTests(ClonedDatabase database) : IClassFixture<ClonedDatabase>
{
    private static readonly DateTimeOffset Now = new(2026, 12, 19, 9, 30, 0, TimeSpan.Zero);

    [Fact]
    public async Task Create_ThenFind_ReturnsTheLedgerWithItsCreationTime()
    {
        var cancel = TestContext.Current.CancellationToken;
        var tenant = new TenantId(Guid.NewGuid());
        await using var writer = database.Context(TestCluster.ServerRole, tenant);
        var id = await new LedgerStore(writer, new FixedTimeProvider(Now)).CreateAsync(cancel);

        await using var reader = database.Context(TestCluster.ServerRole, tenant);
        var found = await new LedgerStore(reader, TimeProvider.System).FindAsync(id, cancel);

        Assert.Equal(new LedgerInfo(id, Now), found);
    }

    [Fact]
    public async Task Find_UnknownLedger_ReturnsNull()
    {
        await using var context = database.Context(TestCluster.ServerRole, new TenantId(Guid.NewGuid()));

        var found = await new LedgerStore(context, TimeProvider.System)
            .FindAsync(new LedgerId(Guid.NewGuid()), TestContext.Current.CancellationToken);

        Assert.Null(found);
    }
}
