namespace Magntre.Core.Tests;

public class EntryLineTests
{
    private static readonly AccountId Account = new(Guid.NewGuid());
    private static readonly Money OneDollar = new(100, CurrencyCode.Parse("USD"));

    [Theory]
    [InlineData(Side.Debit)]
    [InlineData(Side.Credit)]
    public void Constructor_DefinedSide_KeepsTheParts(Side side)
    {
        var line = new EntryLine(Account, OneDollar, side);

        Assert.Equal(Account, line.Account);
        Assert.Equal(OneDollar, line.Money);
        Assert.Equal(side, line.Side);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(3)]
    [InlineData(-1)]
    [InlineData(int.MaxValue)]
    public void Constructor_UndefinedSide_IsRejected(int value)
    {
        var error = Assert.Throws<EntryRejectedException>(() => new EntryLine(Account, OneDollar, (Side)value));

        Assert.Equal(EntryRejectionReason.UndefinedSide, error.Reason);
    }

    [Fact]
    public void Constructor_DefaultSide_IsRejected() =>
        Assert.Throws<EntryRejectedException>(() => new EntryLine(Account, OneDollar, default));

    [Fact]
    public void Constructor_NullAccount_Throws() =>
        Assert.Throws<ArgumentNullException>(() => new EntryLine(null!, OneDollar, Side.Debit));

    [Fact]
    public void Constructor_NullMoney_Throws() =>
        Assert.Throws<ArgumentNullException>(() => new EntryLine(Account, null!, Side.Debit));

    [Fact]
    public void Side_HasExactlyDebitAndCredit()
    {
        Assert.Equal(1, (int)Side.Debit);
        Assert.Equal(2, (int)Side.Credit);
        Assert.Equal(2, Enum.GetValues<Side>().Length);
        Assert.False(Enum.IsDefined(default(Side)));
    }

    [Fact]
    public void Equality_IsByAccountMoneyAndSide()
    {
        var first = new EntryLine(Account, OneDollar, Side.Debit);
        var second = new EntryLine(new AccountId(Account.Value), new Money(100, CurrencyCode.Parse("USD")), Side.Debit);

        Assert.Equal(first, second);
        Assert.NotEqual(first, new EntryLine(Account, OneDollar, Side.Credit));
    }
}
