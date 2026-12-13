using SecKey.App.Services;
using Xunit;

namespace SecKey.Tests;

public sealed class SshKeyNameValidatorTests
{
    [Theory]
    [InlineData(@"..\x")]
    [InlineData("a/b")]
    [InlineData("id ed25519")]
    [InlineData("CON.txt")]
    public void IsValid_RejectsUnsafeFileNames(string name)
    {
        Assert.False(SshKeyNameValidator.IsValid(name));
    }

    [Theory]
    [InlineData("id_ed25519")]
    [InlineData("work-key.2026")]
    public void IsValid_AcceptsSafeFileNames(string name)
    {
        Assert.True(SshKeyNameValidator.IsValid(name));
    }
}
