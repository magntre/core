namespace Magntre.Core;

public sealed record LedgerId
{
    public LedgerId(Guid value)
    {
        if (value == Guid.Empty)
        {
            throw new ArgumentException("A ledger ID cannot be empty.", nameof(value));
        }

        Value = value;
    }

    public Guid Value { get; }

    public override string ToString() => Value.ToString();
}
