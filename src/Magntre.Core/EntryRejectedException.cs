namespace Magntre.Core;

public sealed class EntryRejectedException : Exception
{
    public EntryRejectedException(EntryRejectionReason reason, CurrencyCode? currency = null)
        : base(MessageFor(reason))
    {
        Reason = reason;
        Currency = currency;
    }

    public EntryRejectionReason Reason { get; }

    public CurrencyCode? Currency { get; }

    private static string MessageFor(EntryRejectionReason reason) => reason switch
    {
        EntryRejectionReason.NoLines => "An entry needs at least one line.",
        EntryRejectionReason.TooManyLines => "The entry has more lines than the limit allows.",
        EntryRejectionReason.ZeroAmountLine => "A line cannot have a zero amount.",
        EntryRejectionReason.UndefinedSide => "A line needs a debit or a credit side.",
        EntryRejectionReason.Unbalanced => "Debits and credits do not match in one currency.",
        EntryRejectionReason.AmountOverflow => "A total in one currency is too large.",
        _ => throw new ArgumentOutOfRangeException(nameof(reason)),
    };
}
