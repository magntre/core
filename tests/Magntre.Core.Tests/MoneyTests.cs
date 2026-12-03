namespace Magntre.Core.Tests;

public class MoneyTests
{
    private static readonly CurrencyCode Usd = CurrencyCode.Parse("USD");
    private static readonly CurrencyCode Nzd = CurrencyCode.Parse("NZD");

    [Theory]
    [InlineData(0L)]
    [InlineData(1L)]
    [InlineData(long.MaxValue)]
    public void Constructor_NonNegativeAmount_KeepsAmountAndCurrency(long amount)
    {
        var money = new Money(amount, Usd);

        Assert.Equal(amount, money.Amount);
        Assert.Equal(Usd, money.Currency);
    }

    [Theory]
    [InlineData(-1L)]
    [InlineData(long.MinValue)]
    public void Constructor_NegativeAmount_Throws(long amount) =>
        Assert.Throws<ArgumentOutOfRangeException>(() => new Money(amount, Usd));

    [Fact]
    public void Constructor_NullCurrency_Throws() =>
        Assert.Throws<ArgumentNullException>(() => new Money(1, null!));

    [Fact]
    public void Add_SameCurrency_SumsTheAmounts()
    {
        var total = new Money(250, Usd).Add(new Money(175, CurrencyCode.Parse("USD")));

        Assert.Equal(new Money(425, Usd), total);
    }

    [Fact]
    public void Add_ReachingTheLargestAmount_Succeeds()
    {
        var total = new Money(long.MaxValue - 1, Usd).Add(new Money(1, Usd));

        Assert.Equal(long.MaxValue, total.Amount);
    }

    [Theory]
    [InlineData(long.MaxValue, 1L)]
    [InlineData(1L, long.MaxValue)]
    [InlineData(long.MaxValue, long.MaxValue)]
    public void Add_PastTheLargestAmount_Throws(long first, long second)
    {
        var left = new Money(first, Usd);
        var right = new Money(second, Usd);

        Assert.Throws<OverflowException>(() => left.Add(right));
    }

    [Fact]
    public void Add_DifferentCurrencies_Throws()
    {
        var dollars = new Money(100, Usd);
        var kiwiDollars = new Money(100, Nzd);

        Assert.Throws<InvalidOperationException>(() => dollars.Add(kiwiDollars));
    }

    [Fact]
    public void Add_Null_Throws() =>
        Assert.Throws<ArgumentNullException>(() => new Money(1, Usd).Add(null!));

    [Fact]
    public void Equality_IsByAmountAndCurrency()
    {
        Assert.Equal(new Money(100, Usd), new Money(100, Usd));
        Assert.Equal(new Money(100, Usd).GetHashCode(), new Money(100, Usd).GetHashCode());
        Assert.NotEqual(new Money(100, Usd), new Money(101, Usd));
        Assert.NotEqual(new Money(100, Usd), new Money(100, Nzd));
    }
}
