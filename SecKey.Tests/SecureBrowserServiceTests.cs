using SecKey.App.Services;
using System.Diagnostics;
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
    [InlineData("https://198.51.100.1")]
    [InlineData("https://[2001:db8::1]")]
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

    [Fact]
    public async Task RunProcessAsync_CancellationTerminatesTheStartedProcess()
    {
        var directory = Path.Combine(Path.GetTempPath(), "seckey-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var pidPath = Path.Combine(directory, "pid.txt");
        var powershell = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        var escapedPath = pidPath.Replace("'", "''", StringComparison.Ordinal);
        using var cancellation = new CancellationTokenSource();
        var operation = SecureBrowserService.RunProcessAsync(powershell,
            ["-NoProfile", "-NonInteractive", "-Command",
                $"[IO.File]::WriteAllText('{escapedPath}', $PID.ToString()); Start-Sleep -Seconds 30"],
            cancellation.Token);
        var pid = 0;
        try
        {
            for (var i = 0; i < 100 && !File.Exists(pidPath); i++)
                await Task.Delay(100);
            Assert.True(File.Exists(pidPath), "The test process did not start.");
            pid = int.Parse(await File.ReadAllTextAsync(pidPath));

            cancellation.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => operation.WaitAsync(TimeSpan.FromSeconds(10)));

            try
            {
                using var process = Process.GetProcessById(pid);
                Assert.True(process.HasExited, "The cancelled process is still running.");
            }
            catch (ArgumentException)
            {
                // A reaped process is no longer returned by GetProcessById.
            }
        }
        finally
        {
            cancellation.Cancel();
            try { await operation; }
            catch (OperationCanceledException) { }
            if (pid != 0)
            {
                try
                {
                    using var process = Process.GetProcessById(pid);
                    if (!process.HasExited)
                    {
                        process.Kill(entireProcessTree: true);
                        await process.WaitForExitAsync();
                    }
                }
                catch (ArgumentException) { }
            }
            Directory.Delete(directory, true);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ShutdownAsync_CancelsStartupAndCleansUpAnyCreatedSession(bool manifestCreated)
    {
        var root = Directory.CreateTempSubdirectory("seckey-browser-shutdown-");
        var startupReached = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var downCalls = 0;
        async Task<string> RunFakeDocker(
            string executable, IReadOnlyList<string> args, CancellationToken cancellationToken, TimeSpan? timeout)
        {
            if ((!manifestCreated && args[0] == "version")
                || (manifestCreated && args.Contains("up")))
            {
                startupReached.TrySetResult();
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            }
            if (args.Contains("down"))
                Interlocked.Increment(ref downCalls);
            return args[0] == "info" ? "linux" : "28.0.0";
        }

        try
        {
            using var browser = new SecureBrowserService(root.FullName, root.FullName, RunFakeDocker, "fake-docker.exe");
            var start = browser.StartAsync("ordinary", null);
            try
            {
                await startupReached.Task.WaitAsync(TimeSpan.FromSeconds(10));

                await browser.ShutdownAsync().WaitAsync(TimeSpan.FromSeconds(10));
                await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await start);

                Assert.False(browser.HasSession);
                Assert.Equal(manifestCreated ? 1 : 0, downCalls);
                await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await browser.StartAsync("ordinary", null));
            }
            finally
            {
                if (!browser.IsShuttingDown)
                    await browser.ShutdownAsync().WaitAsync(TimeSpan.FromSeconds(10));
            }
        }
        finally
        {
            root.Delete(recursive: true);
        }
    }
}
