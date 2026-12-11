namespace Magntre.Core;

public enum EntryRejectionReason
{
    NoLines = 1,
    TooManyLines = 2,
    ZeroAmountLine = 3,
    UndefinedSide = 4,
    Unbalanced = 5,
    AmountOverflow = 6,
}
