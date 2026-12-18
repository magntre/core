namespace Magntre.Core.Tests;

public class LedgerIdTests
{
    [Fact]
    public void Constructor_AnyNonEmptyGuid_KeepsTheValue()
    {
        var value = Guid.NewGuid();

        Assert.Equal(value, new LedgerId(value).Value);
    }

    [Fact]
    public void Constructor_EmptyGuid_Throws() =>
        Assert.Throws<ArgumentException>(() => new LedgerId(Guid.Empty));

    [Fact]
    public void ToString_IsLowercaseAndHyphenated() =>
        Assert.Equal(
            "123e4567-e89b-12d3-a456-426614174000",
            new LedgerId(Guid.Parse("123E4567-E89B-12D3-A456-426614174000")).ToString());

    [Fact]
    public void Equality_IsByValue()
    {
        var value = Guid.NewGuid();

        Assert.Equal(new LedgerId(value), new LedgerId(value));
        Assert.NotEqual(new LedgerId(value), new LedgerId(Guid.NewGuid()));
    }
}
