namespace Magntre.Core.Persistence;

internal sealed class Ledger
{
    public required Guid TenantId { get; init; }

    public required Guid Id { get; init; }

    public required DateTimeOffset CreatedAt { get; init; }
}
