namespace Magntre.Core;

public sealed record EntryLine
{
    public EntryLine(AccountId account, Money money, Side side)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(money);

        if (side is not (Side.Debit or Side.Credit))
        {
            throw new EntryRejectedException(EntryRejectionReason.UndefinedSide);
        }

        Account = account;
        Money = money;
        Side = side;
    }

    public AccountId Account { get; }

    public Money Money { get; }

    public Side Side { get; }
}
