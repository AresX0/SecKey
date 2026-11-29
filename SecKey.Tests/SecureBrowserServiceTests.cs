using SecKey.App.Services;
using Xunit;

namespace SecKey.Tests;

public sealed class SecureBrowserServiceTests
{
    [Theory]
    [InlineData("http://localhost")]
    [InlineData("https://router.local")]
    [InlineData("https://10.0.0.1")]
    [InlineData("https://127.0.0.1")]
    [InlineData("https://[::1]")]
    [InlineData("https://[fc00::1]")]
    [InlineData("https://user:password@example.com")]
    [InlineData("file:///tmp/sample")]
    [InlineData("https://example.com:445")]
    [InlineData("https://example.com/path with space")]
    [InlineData("https://example.com\\@localhost")]
    public void ValidatePublicHttpUrl_RejectsUnsafeDestinations(string url)
    {
        Assert.Throws<ArgumentException>(() => SecureBrowserService.ValidatePublicHttpUrl(url));
    }

    [Theory]
    [InlineData("https://example.com")]
    [InlineData("http://example.onion/research")]
    public void ValidatePublicHttpUrl_AllowsPublicWebDestinations(string url)
    {
        var normalized = SecureBrowserService.ValidatePublicHttpUrl(url);

        Assert.Equal(new Uri(url).AbsoluteUri, normalized);
    }

    [Theory]
    [InlineData("Endpoint=192.168.1.1:51820")]
    [InlineData("Endpoint=localhost:51820")]
    [InlineData("Endpoint=8.8.8.8:51820\nPostUp=echo unsafe")]
    public void ValidateVpnConfiguration_RejectsPrivateOrHookedProfiles(string endpoint)
    {
        var directory = Path.Combine(Path.GetTempPath(), "seckey-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "provider.conf");
        File.WriteAllText(path, $"""
[Interface]
PrivateKey=test
[Peer]
PublicKey=test
{endpoint}
""");

        try
        {
            Assert.Throws<ArgumentException>(() => SecureBrowserService.ValidateVpnConfiguration(path));
        }
        finally
        {
            Directory.Delete(directory, true);
        }
    }

    [Fact]
    public void ValidateVpnConfiguration_AllowsPublicIpv4WithoutHooks()
    {
        var directory = Path.Combine(Path.GetTempPath(), "seckey-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "provider.conf");
        File.WriteAllText(path, """
[Interface]
PrivateKey=test
[Peer]
PublicKey=test
Endpoint=8.8.8.8:51820
""");

        try
        {
            SecureBrowserService.ValidateVpnConfiguration(path);
        }
        finally
        {
            Directory.Delete(directory, true);
        }
    }
}
