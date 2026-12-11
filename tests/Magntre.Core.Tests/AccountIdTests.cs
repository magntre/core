namespace Magntre.Core.Tests;

public class AccountIdTests
{
    [Fact]
    public void Constructor_AnyNonEmptyGuid_KeepsTheValue()
    {
        var value = Guid.NewGuid();

        Assert.Equal(value, new AccountId(value).Value);
    }

    [Fact]
    public void Constructor_EmptyGuid_Throws() =>
        Assert.Throws<ArgumentException>(() => new AccountId(Guid.Empty));

    [Fact]
    public void ToString_IsLowercaseAndHyphenated() =>
        Assert.Equal(
            "123e4567-e89b-12d3-a456-426614174000",
            new AccountId(Guid.Parse("123E4567-E89B-12D3-A456-426614174000")).ToString());

    [Fact]
    public void Equality_IsByValue()
    {
        var value = Guid.NewGuid();

        Assert.Equal(new AccountId(value), new AccountId(value));
        Assert.NotEqual(new AccountId(value), new AccountId(Guid.NewGuid()));
    }
}
