namespace Magntre.Core.Tests;

public class EntryTests
{
    private static readonly CurrencyCode Usd = CurrencyCode.Parse("USD");
    private static readonly CurrencyCode Nzd = CurrencyCode.Parse("NZD");

    [Fact]
    public void Constructor_BalancedLines_KeepsTheLinesInOrder()
    {
        EntryLine[] lines = [Debit(100, Usd), Credit(60, Usd), Credit(40, Usd)];

        var entry = new Entry(lines);

        Assert.Equal<IEnumerable<EntryLine>>(lines, entry.Lines);
    }

    [Fact]
    public void Constructor_ChangingTheSourceListLater_DoesNotChangeTheEntry()
    {
        var lines = new List<EntryLine> { Debit(100, Usd), Credit(100, Usd) };
        var entry = new Entry(lines);

        lines.Add(Debit(5, Usd));
        lines.RemoveAt(0);

        Assert.Equal(2, entry.Lines.Length);
        Assert.Equal(Side.Debit, entry.Lines[0].Side);
    }

    [Fact]
    public void Constructor_NullLines_Throws() =>
        Assert.Throws<ArgumentNullException>(() => new Entry(null!));

    [Fact]
    public void Constructor_NullSettings_Throws() =>
        Assert.Throws<ArgumentNullException>(() => new Entry([Debit(1, Usd), Credit(1, Usd)], null!));

    [Fact]
    public void Constructor_NullLine_Throws()
    {
        EntryLine[] lines = [Debit(100, Usd), null!];

        Assert.Throws<ArgumentNullException>(() => new Entry(lines));
    }

    [Fact]
    public void Constructor_NoLines_IsRejected() =>
        Assert.Equal(EntryRejectionReason.NoLines, Reject([]).Reason);

    [Fact]
    public void Constructor_OneLine_IsRejectedAsUnbalanced()
    {
        var error = Reject([Debit(100, Usd)]);

        Assert.Equal(EntryRejectionReason.Unbalanced, error.Reason);
        Assert.Equal(Usd, error.Currency);
    }

    [Fact]
    public void Constructor_OnlyDebits_IsRejectedAsUnbalanced() =>
        Assert.Equal(EntryRejectionReason.Unbalanced, Reject([Debit(50, Usd), Debit(50, Usd)]).Reason);

    [Fact]
    public void Constructor_ZeroAmountLineAlone_IsRejected() =>
        Assert.Equal(EntryRejectionReason.ZeroAmountLine, Reject([Debit(0, Usd)]).Reason);

    [Fact]
    public void Constructor_ZeroAmountPair_IsRejected() =>
        Assert.Equal(EntryRejectionReason.ZeroAmountLine, Reject([Debit(0, Usd), Credit(0, Usd)]).Reason);

    [Fact]
    public void Constructor_ZeroAmountLineInsideABalancedEntry_IsRejected() =>
        Assert.Equal(
            EntryRejectionReason.ZeroAmountLine,
            Reject([Debit(100, Usd), Credit(0, Usd), Credit(100, Usd)]).Reason);

    [Fact]
    public void Constructor_TwoCurrenciesEachBalanced_IsAccepted()
    {
        var entry = new Entry([Debit(100, Usd), Credit(100, Usd), Debit(165, Nzd), Credit(165, Nzd)]);

        Assert.Equal(4, entry.Lines.Length);
    }

    [Fact]
    public void Constructor_OneCurrencyBalancedAndOneNot_IsRejectedForTheUnbalancedOne()
    {
        var error = Reject([Debit(100, Usd), Credit(100, Usd), Debit(165, Nzd), Credit(160, Nzd)]);

        Assert.Equal(EntryRejectionReason.Unbalanced, error.Reason);
        Assert.Equal(Nzd, error.Currency);
    }

    [Fact]
    public void Constructor_TotalsThatCancelAcrossCurrencies_AreRejected()
    {
        var error = Reject([Debit(100, Usd), Credit(100, Nzd)]);

        Assert.Equal(EntryRejectionReason.Unbalanced, error.Reason);
    }

    [Fact]
    public void Constructor_EachSideReachingTheLargestAmount_IsAccepted()
    {
        var entry = new Entry([Debit(long.MaxValue - 1, Usd), Debit(1, Usd), Credit(long.MaxValue, Usd)]);

        Assert.Equal(3, entry.Lines.Length);
    }

    [Fact]
    public void Constructor_DebitsAboveTheLargestAmount_AreRejectedAsOverflow()
    {
        var error = Reject([Debit(long.MaxValue, Usd), Debit(1, Usd), Credit(long.MaxValue, Usd)]);

        Assert.Equal(EntryRejectionReason.AmountOverflow, error.Reason);
        Assert.Equal(Usd, error.Currency);
    }

    [Fact]
    public void Constructor_CreditsAboveTheLargestAmount_AreRejectedAsOverflow()
    {
        var error = Reject([Debit(long.MaxValue, Nzd), Credit(long.MaxValue, Nzd), Credit(1, Nzd)]);

        Assert.Equal(EntryRejectionReason.AmountOverflow, error.Reason);
        Assert.Equal(Nzd, error.Currency);
    }

    [Fact]
    public void Settings_DefaultLimit_IsOneThousandLines()
    {
        Assert.Equal(1000, new EntrySettings().MaxLines);
        Assert.Equal(1000, EntrySettings.DefaultMaxLines);
    }

    [Fact]
    public void Constructor_DefaultLimit_AcceptsOneThousandLinesAndRejectsOneMore()
    {
        var accepted = new Entry(BalancedLines(1000));
        var error = Reject(BalancedLines(1001));

        Assert.Equal(1000, accepted.Lines.Length);
        Assert.Equal(EntryRejectionReason.TooManyLines, error.Reason);
    }

    [Fact]
    public void Constructor_SmallLimit_AcceptsExactlyTheLimit()
    {
        var settings = new EntrySettings { MaxLines = 3 };

        var entry = new Entry([Debit(100, Usd), Credit(60, Usd), Credit(40, Usd)], settings);
        var error = Assert.Throws<EntryRejectedException>(
            () => new Entry([Debit(100, Usd), Credit(60, Usd), Credit(30, Usd), Credit(10, Usd)], settings));

        Assert.Equal(3, entry.Lines.Length);
        Assert.Equal(EntryRejectionReason.TooManyLines, error.Reason);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(int.MinValue)]
    public void Settings_LimitBelowOne_Throws(int maxLines) =>
        Assert.Throws<ArgumentOutOfRangeException>(() => new EntrySettings { MaxLines = maxLines });

    [Fact]
    public void Settings_LimitOfOne_IsAccepted() =>
        Assert.Equal(1, new EntrySettings { MaxLines = 1 }.MaxLines);

    [Fact]
    public void Rejection_MessagesNameNoAmountsOrCurrencies()
    {
        var error = Reject([Debit(123456, Usd), Credit(1, Usd)]);

        Assert.DoesNotContain("123456", error.Message);
        Assert.DoesNotContain("USD", error.Message);
    }

    [Theory]
    [InlineData(EntryRejectionReason.NoLines)]
    [InlineData(EntryRejectionReason.TooManyLines)]
    [InlineData(EntryRejectionReason.ZeroAmountLine)]
    [InlineData(EntryRejectionReason.UndefinedSide)]
    [InlineData(EntryRejectionReason.Unbalanced)]
    [InlineData(EntryRejectionReason.AmountOverflow)]
    public void Rejection_EveryReason_HasItsOwnMessage(EntryRejectionReason reason)
    {
        var error = new EntryRejectedException(reason);

        Assert.Equal(reason, error.Reason);
        Assert.False(string.IsNullOrWhiteSpace(error.Message));
        Assert.Null(error.Currency);
    }

    [Fact]
    public void Rejection_ReasonsHaveDistinctMessages()
    {
        var messages = Enum.GetValues<EntryRejectionReason>()
            .Select(reason => new EntryRejectedException(reason).Message)
            .ToList();

        Assert.Equal(messages.Count, messages.Distinct(StringComparer.Ordinal).Count());
    }

    [Fact]
    public void Rejection_UnknownReason_Throws() =>
        Assert.Throws<ArgumentOutOfRangeException>(() => new EntryRejectedException((EntryRejectionReason)0));

    private static EntryLine Debit(long amount, CurrencyCode currency) =>
        new(new AccountId(Guid.NewGuid()), new Money(amount, currency), Side.Debit);

    private static EntryLine Credit(long amount, CurrencyCode currency) =>
        new(new AccountId(Guid.NewGuid()), new Money(amount, currency), Side.Credit);

    private static EntryLine[] BalancedLines(int count)
    {
        var lines = new EntryLine[count];
        for (var i = 0; i < count; i++)
        {
            lines[i] = i % 2 == 0 ? Debit(1, Usd) : Credit(1, Usd);
        }

        return lines;
    }

    private static EntryRejectedException Reject(EntryLine[] lines) =>
        Assert.Throws<EntryRejectedException>(() => new Entry(lines));
}
