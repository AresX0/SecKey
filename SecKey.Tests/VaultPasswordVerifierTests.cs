using System.Security.Cryptography;
using System.Text;
using SecKey.App.Services;
using Xunit;

namespace SecKey.Tests;

public sealed class VaultPasswordVerifierTests
{
    [Fact]
    public void CreatedVerifier_UsesSaltedPbkdf2AndAcceptsOnlyMatchingPassword()
    {
        var stored = VaultPasswordVerifier.Create("correct horse battery staple");

        Assert.StartsWith("pbkdf2-sha256-v2$", stored, StringComparison.Ordinal);
        Assert.True(VaultPasswordVerifier.Verify(stored, "correct horse battery staple", out var upgraded));
        Assert.Null(upgraded);
        Assert.False(VaultPasswordVerifier.Verify(stored, "wrong password", out _));
    }

    [Fact]
    public void LegacySha256Verifier_IsUpgradedAfterSuccessfulLogin()
    {
        var legacy = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes("legacy password")));

        Assert.True(VaultPasswordVerifier.Verify(legacy, "legacy password", out var upgraded));
        Assert.NotNull(upgraded);
        Assert.StartsWith("pbkdf2-sha256-v2$", upgraded, StringComparison.Ordinal);
        Assert.True(VaultPasswordVerifier.Verify(upgraded, "legacy password", out _));
    }

    [Fact]
    public void StoredVerifier_DoesNotContainTheVaultEncryptionKey()
    {
        var stored = VaultPasswordVerifier.Create("vault password", out var key);
        var verifier = Convert.FromBase64String(stored.Split('$')[3]);
        try
        {
            Assert.False(CryptographicOperations.FixedTimeEquals(key, verifier));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(verifier);
        }
    }

    [Theory]
    [InlineData("pbkdf2-sha256$0$bad$bad")]
    [InlineData("pbkdf2-sha256$999999999$bad$bad")]
    [InlineData("not-a-verifier")]
    public void MalformedVerifier_IsRejected(string stored)
    {
        Assert.False(VaultPasswordVerifier.Verify(stored, "password", out var upgraded));
        Assert.Null(upgraded);
    }
}
