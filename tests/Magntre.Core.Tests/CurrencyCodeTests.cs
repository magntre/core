namespace Magntre.Core.Tests;

public class CurrencyCodeTests
{
    [Theory]
    [InlineData("USD")]
    [InlineData("NZD")]
    [InlineData("JPY")]
    public void Parse_ValidCode_KeepsTheText(string text)
    {
        var code = CurrencyCode.Parse(text);

        Assert.Equal(text, code.Value);
        Assert.Equal(text, code.ToString());
    }

    [Fact]
    public void Parse_Lowercase_IsRejectedAndNotFixed() =>
        Assert.Throws<FormatException>(() => CurrencyCode.Parse("usd"));

    [Theory]
    [InlineData("")]
    [InlineData("US")]
    [InlineData("USDX")]
    [InlineData(" USD")]
    public void Parse_WrongLengthOrPadding_IsRejected(string text) =>
        Assert.Throws<FormatException>(() => CurrencyCode.Parse(text));

    [Theory]
    [InlineData("U5D")]
    [InlineData("US1")]
    [InlineData("$$$")]
    [InlineData("ÜSD")]
    public void Parse_NotThreeAsciiUppercaseLetters_IsRejected(string text) =>
        Assert.Throws<FormatException>(() => CurrencyCode.Parse(text));

    [Fact]
    public void Parse_Null_Throws() =>
        Assert.Throws<ArgumentNullException>(() => CurrencyCode.Parse((string)null!));

    [Fact]
    public void Parse_InvalidInput_DoesNotEchoItInTheMessage()
    {
        var error = Assert.Throws<FormatException>(() => CurrencyCode.Parse("secret-input"));

        Assert.DoesNotContain("secret", error.Message);
    }

    [Fact]
    public void TryParse_ValidCode_ReturnsTheCode()
    {
        Assert.True(CurrencyCode.TryParse("NZD", out var code));
        Assert.Equal("NZD", code.Value);
    }

    [Fact]
    public void TryParse_InvalidOrNull_ReturnsFalseAndNoCode()
    {
        Assert.False(CurrencyCode.TryParse("nzd", out var lowercase));
        Assert.Null(lowercase);

        Assert.False(CurrencyCode.TryParse(null, out var missing));
        Assert.Null(missing);
    }

    [Fact]
    public void SpanParsing_BehavesLikeStringParsing()
    {
        Assert.Equal(CurrencyCode.Parse("USD"), CurrencyCode.Parse("USD".AsSpan(), null));
        Assert.False(CurrencyCode.TryParse("US".AsSpan(), null, out _));
    }

    [Fact]
    public void ParsingThroughTheInterface_BehavesLikeTheTypeItself()
    {
        Assert.Equal(CurrencyCode.Parse("USD"), ParseWith<CurrencyCode>("USD"));
        Assert.Throws<FormatException>(() => ParseWith<CurrencyCode>("usd"));
    }

    [Fact]
    public void FormatProvider_IsIgnored()
    {
        var provider = new ThrowingProvider();

        Assert.Equal("USD", CurrencyCode.Parse("USD", provider).Value);
        Assert.False(CurrencyCode.TryParse("usd", provider, out _));
    }

    [Fact]
    public void Equality_IsByText()
    {
        var first = CurrencyCode.Parse("USD");
        var second = CurrencyCode.Parse("USD");

        Assert.Equal(first, second);
        Assert.Equal(first.GetHashCode(), second.GetHashCode());
        Assert.NotEqual(first, CurrencyCode.Parse("NZD"));
    }

    private static T ParseWith<T>(string text) where T : IParsable<T> => T.Parse(text, null);

    private sealed class ThrowingProvider : IFormatProvider
    {
        public object? GetFormat(Type? formatType) =>
            throw new InvalidOperationException("The format provider must not be used.");
    }
}
