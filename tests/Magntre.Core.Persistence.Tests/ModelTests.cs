using System.Linq.Expressions;
using System.Reflection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Magntre.Core.Persistence.Tests;

public class ModelTests
{
    private static CoreDbContext NewContext() =>
        new(CoreDbContext.CreateOptions("Host=unused"), tenant: null);

    [Fact]
    public void EveryEntity_HasAQueryFilterThatIsOnlyTheTenantComparison()
    {
        using var context = NewContext();

        var unfiltered = context.Model.GetEntityTypes()
            .Where(entity => entity.GetDeclaredQueryFilters() is not { Count: > 0 } filters
                || !filters.All(filter => IsTenantComparison(filter.Expression)))
            .Select(entity => entity.Name)
            .ToList();

        Assert.NotEmpty(context.Model.GetEntityTypes());
        Assert.Empty(unfiltered);
    }

    [Fact]
    public void Model_HasNoChangesThatNoMigrationCovers()
    {
        using var context = NewContext();

        Assert.False(context.Database.HasPendingModelChanges());
    }

    [Fact]
    public async Task Create_OnAContextWithoutATenant_Throws()
    {
        await using var context = NewContext();

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            new LedgerStore(context, TimeProvider.System).CreateAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Query_OnAContextWithoutATenant_Throws()
    {
        await using var context = NewContext();

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            context.Set<Ledger>().ToListAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public void Migrations_HaveNoDownMethod()
    {
        var migrations = typeof(CoreDbContext).Assembly.GetTypes()
            .Where(type => type.IsSubclassOf(typeof(Migration)))
            .ToList();

        var withDown = migrations
            .Where(type => type.GetMethod(
                "Down",
                BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly,
                [typeof(MigrationBuilder)]) is not null)
            .Select(type => type.Name)
            .ToList();

        Assert.NotEmpty(migrations);
        Assert.Empty(withDown);
    }

    private static bool IsTenantComparison(LambdaExpression? filter) =>
        filter?.Body is BinaryExpression
        {
            NodeType: ExpressionType.Equal,
            Left: MemberExpression { Member.Name: nameof(Ledger.TenantId) },
            Right: MemberExpression
            {
                Member.Name: nameof(TenantId.Value),
                Expression: MemberExpression { Member.Name: nameof(CoreDbContext.RequiredTenant) },
            },
        };
}
