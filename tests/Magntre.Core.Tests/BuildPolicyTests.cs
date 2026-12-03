namespace Magntre.Core.Tests;

public class BuildPolicyTests
{
    [Fact]
    public void LongArithmetic_OverflowThrows()
    {
        var maximum = long.MaxValue;
        var one = 1L;

        Assert.Throws<OverflowException>(() => maximum + one);
    }
}
