using System.Collections.Immutable;
using System.Diagnostics;

namespace Magntre.Core;

public sealed class Entry
{
    public Entry(IReadOnlyCollection<EntryLine> lines)
        : this(lines, new EntrySettings())
    {
    }

    public Entry(IReadOnlyCollection<EntryLine> lines, EntrySettings settings)
    {
        ArgumentNullException.ThrowIfNull(lines);
        ArgumentNullException.ThrowIfNull(settings);

        if (lines.Count == 0)
        {
            throw new EntryRejectedException(EntryRejectionReason.NoLines);
        }

        if (lines.Count > settings.MaxLines)
        {
            throw new EntryRejectedException(EntryRejectionReason.TooManyLines);
        }

        var copy = ImmutableArray.CreateRange(lines);
        var totals = new Dictionary<CurrencyCode, Totals>();

        foreach (var line in copy)
        {
            ArgumentNullException.ThrowIfNull(line);

            if (line.Money.Amount == 0)
            {
                throw new EntryRejectedException(EntryRejectionReason.ZeroAmountLine);
            }

            var currency = line.Money.Currency;
            totals[currency] = Accumulate(totals.GetValueOrDefault(currency), line);
        }

        foreach (var (currency, total) in totals)
        {
            if (total.Debits != total.Credits)
            {
                throw new EntryRejectedException(EntryRejectionReason.Unbalanced, currency);
            }
        }

        Lines = copy;
    }

    public ImmutableArray<EntryLine> Lines { get; }

    private static Totals Accumulate(Totals totals, EntryLine line)
    {
        try
        {
            return line.Side switch
            {
                Side.Debit => totals with { Debits = checked(totals.Debits + line.Money.Amount) },
                Side.Credit => totals with { Credits = checked(totals.Credits + line.Money.Amount) },
                _ => throw new UnreachableException(),
            };
        }
        catch (OverflowException)
        {
            throw new EntryRejectedException(EntryRejectionReason.AmountOverflow, line.Money.Currency);
        }
    }

    private readonly record struct Totals(long Debits, long Credits);
}
