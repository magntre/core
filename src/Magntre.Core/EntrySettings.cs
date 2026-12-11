namespace Magntre.Core;

public sealed record EntrySettings
{
    public const int DefaultMaxLines = 1000;

    public int MaxLines
    {
        get;
        init
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(value, 1);
            field = value;
        }
    } = DefaultMaxLines;
}
