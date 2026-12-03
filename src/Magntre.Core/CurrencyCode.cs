using System.Diagnostics.CodeAnalysis;

namespace Magntre.Core;

public sealed record CurrencyCode : ISpanParsable<CurrencyCode>
{
    private const int Length = 3;

    private const string InvalidMessage = "A currency code is exactly three uppercase letters A to Z.";

    private CurrencyCode(string value) => Value = value;

    public string Value { get; }

    public override string ToString() => Value;

    public static CurrencyCode Parse(string s) => Parse(s, null);

    public static CurrencyCode Parse(string s, IFormatProvider? provider)
    {
        ArgumentNullException.ThrowIfNull(s);
        return Parse(s.AsSpan(), provider);
    }

    public static CurrencyCode Parse(ReadOnlySpan<char> s, IFormatProvider? provider) =>
        TryParse(s, provider, out var result) ? result : throw new FormatException(InvalidMessage);

    public static bool TryParse([NotNullWhen(true)] string? s, [MaybeNullWhen(false)] out CurrencyCode result) =>
        TryParse(s, null, out result);

    public static bool TryParse(
        [NotNullWhen(true)] string? s,
        IFormatProvider? provider,
        [MaybeNullWhen(false)] out CurrencyCode result) =>
        TryParse(s.AsSpan(), provider, out result);

    public static bool TryParse(
        ReadOnlySpan<char> s,
        IFormatProvider? provider,
        [MaybeNullWhen(false)] out CurrencyCode result)
    {
        if (s.Length == Length
            && char.IsAsciiLetterUpper(s[0])
            && char.IsAsciiLetterUpper(s[1])
            && char.IsAsciiLetterUpper(s[2]))
        {
            result = new CurrencyCode(new string(s));
            return true;
        }

        result = null;
        return false;
    }
}
