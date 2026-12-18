using System.Reflection;
using System.Runtime.InteropServices;
using Magntre.Core.Persistence;

namespace Magntre.Core.Tests;

public class NoFloatingPointTests
{
    private const BindingFlags EveryMember =
        BindingFlags.Public
        | BindingFlags.NonPublic
        | BindingFlags.Instance
        | BindingFlags.Static
        | BindingFlags.DeclaredOnly;

    private static readonly Type[] FloatingPointTypes =
        [typeof(float), typeof(double), typeof(decimal), typeof(Half), typeof(NFloat)];

    private static readonly Assembly[] ScannedAssemblies =
        [typeof(Money).Assembly, typeof(CoreDbContext).Assembly];

    [Fact]
    public void TheScanCoversTheMoneyTypesAndThePersistenceTypes()
    {
        var scanned = ScannedAssemblies.SelectMany(assembly => assembly.GetTypes()).ToList();

        Assert.Contains(typeof(Money), scanned);
        Assert.Contains(typeof(CurrencyCode), scanned);
        Assert.Contains(typeof(CoreDbContext), scanned);
    }

    [Fact]
    public void NoSignatureInTheCoreAssembliesUsesFloatingPoint()
    {
        var violations = ScannedAssemblies.SelectMany(assembly => assembly.GetTypes())
            .SelectMany(SignatureTypes)
            .Where(signature => MentionsFloatingPoint(signature.Type))
            .Select(signature => signature.Member)
            .ToList();

        Assert.Empty(violations);
    }

    [Theory]
    [InlineData(typeof(HasDoubleProperty))]
    [InlineData(typeof(HasHiddenDecimalField))]
    [InlineData(typeof(ReturnsFloat))]
    [InlineData(typeof(TakesHalf))]
    [InlineData(typeof(HasDoubleConstructor))]
    [InlineData(typeof(DerivesFromDoubleList))]
    [InlineData(typeof(IExtendsDoubleSequence))]
    public void TheScan_ReportsFloatingPointInEachPlaceAMemberCanHideIt(Type owner) =>
        Assert.Contains(SignatureTypes(owner), signature => MentionsFloatingPoint(signature.Type));

    [Theory]
    [InlineData(typeof(float))]
    [InlineData(typeof(double))]
    [InlineData(typeof(decimal))]
    [InlineData(typeof(Half))]
    [InlineData(typeof(NFloat))]
    [InlineData(typeof(double[]))]
    [InlineData(typeof(decimal?))]
    [InlineData(typeof(List<float>))]
    [InlineData(typeof(Dictionary<string, List<double>>))]
    public void TheDetector_FindsFloatingPointHiddenInATypeShape(Type type) =>
        Assert.True(MentionsFloatingPoint(type));

    [Fact]
    public void TheDetector_FindsFloatingPointBehindAReference() =>
        Assert.True(MentionsFloatingPoint(typeof(double).MakeByRefType()));

    [Theory]
    [InlineData(typeof(long))]
    [InlineData(typeof(string))]
    [InlineData(typeof(List<long>))]
    public void TheDetector_IgnoresOtherTypes(Type type) =>
        Assert.False(MentionsFloatingPoint(type));

    private static bool MentionsFloatingPoint(Type type)
    {
        if (FloatingPointTypes.Contains(type))
        {
            return true;
        }

        if (type.HasElementType)
        {
            return MentionsFloatingPoint(type.GetElementType()!);
        }

        return type.IsGenericType && type.GetGenericArguments().Any(MentionsFloatingPoint);
    }

    private static IEnumerable<(string Member, Type Type)> SignatureTypes(Type owner)
    {
        if (owner.BaseType is not null)
        {
            yield return ($"{owner.Name} : {owner.BaseType.Name}", owner.BaseType);
        }

        foreach (var contract in owner.GetInterfaces())
        {
            yield return ($"{owner.Name} : {contract.Name}", contract);
        }

        foreach (var field in owner.GetFields(EveryMember))
        {
            yield return ($"{owner.Name}.{field.Name}", field.FieldType);
        }

        foreach (var property in owner.GetProperties(EveryMember))
        {
            yield return ($"{owner.Name}.{property.Name}", property.PropertyType);
        }

        foreach (var method in owner.GetMethods(EveryMember))
        {
            yield return ($"{owner.Name}.{method.Name}", method.ReturnType);

            foreach (var parameter in method.GetParameters())
            {
                yield return ($"{owner.Name}.{method.Name}", parameter.ParameterType);
            }
        }

        foreach (var constructor in owner.GetConstructors(EveryMember))
        {
            foreach (var parameter in constructor.GetParameters())
            {
                yield return ($"{owner.Name}.{constructor.Name}", parameter.ParameterType);
            }
        }
    }

    public sealed class HasDoubleProperty
    {
        public double Value { get; set; }
    }

    public sealed class HasHiddenDecimalField
    {
        private readonly decimal hidden = 1.5m;

        public long Read() => (long)hidden;
    }

    public static class ReturnsFloat
    {
        public static float Get() => 1f;
    }

    public static class TakesHalf
    {
        public static long Take(Half value) => (long)value;
    }

    public sealed class HasDoubleConstructor
    {
        public HasDoubleConstructor(double value) => Value = (long)value;

        public long Value { get; }
    }

    public sealed class DerivesFromDoubleList : List<double>;

    public interface IExtendsDoubleSequence : IEnumerable<double>;
}
