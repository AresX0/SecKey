using System.Security.Cryptography;
using System.Text.Json;
using SecKey.App.Services;
using Xunit;

namespace SecKey.Tests;

public sealed class NativeSecurityPortServiceVaultTests
{
    [Fact]
    public void SaveVault_EncryptsMetadataAndUsesFreshNonce()
    {
        var root = Path.Combine(Path.GetTempPath(), "seckey-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var service = new NativeSecurityPortService(root);
        var key = RandomNumberGenerator.GetBytes(32);
        var items = new List<VaultSecretItem>
        {
            new("id-1", "metadata-marker", "user-marker", "cipher-marker", "notes-marker", DateTime.UtcNow)
        };
        var path = Path.Combine(root, "security-vault.json");
        try
        {
            service.SaveVault(items, key);
            var firstSave = File.ReadAllText(path);
            service.SaveVault(items, key);
            var secondSave = File.ReadAllText(path);

            Assert.DoesNotContain("metadata-marker", firstSave, StringComparison.Ordinal);
            Assert.DoesNotContain("user-marker", firstSave, StringComparison.Ordinal);
            Assert.NotEqual(firstSave, secondSave);
            Assert.Equal(items, service.LoadVault(key));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public void LoadVault_RejectsWrongPasswordDerivedKey()
    {
        var root = Path.Combine(Path.GetTempPath(), "seckey-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var service = new NativeSecurityPortService(root);
        var item = new VaultSecretItem("id-1", "entry", "user", "cipher", "notes", DateTime.UtcNow);
        var correctKey = RandomNumberGenerator.GetBytes(32);
        var wrongKey = RandomNumberGenerator.GetBytes(32);
        try
        {
            service.SaveVault([item], correctKey);

            Assert.ThrowsAny<CryptographicException>(() => service.LoadVault(wrongKey));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(correctKey);
            CryptographicOperations.ZeroMemory(wrongKey);
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public void LoadVault_MigratesLegacyDpapiJsonToEncryptedEnvelope()
    {
        var root = Path.Combine(Path.GetTempPath(), "seckey-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var path = Path.Combine(root, "security-vault.json");
        var item = new VaultSecretItem("id-1", "legacy-marker", "user", "cipher", "notes", DateTime.UtcNow);
        File.WriteAllText(path, JsonSerializer.Serialize(new[] { item }));
        var service = new NativeSecurityPortService(root);
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            Assert.Equal(new[] { item }, service.LoadVault(key));
            Assert.DoesNotContain("legacy-marker", File.ReadAllText(path), StringComparison.Ordinal);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            Directory.Delete(root, true);
        }
    }
}
