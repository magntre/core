namespace Magntre.Core;

public sealed record Money
{
    public Money(long amount, CurrencyCode currency)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(amount);
        ArgumentNullException.ThrowIfNull(currency);
        Amount = amount;
        Currency = currency;
    }

    public long Amount { get; }

    public CurrencyCode Currency { get; }

    public Money Add(Money other)
    {
        ArgumentNullException.ThrowIfNull(other);

        if (other.Currency != Currency)
        {
            throw new InvalidOperationException("Amounts in different currencies cannot be added.");
        }

        return new Money(Amount + other.Amount, Currency);
    }
}
