using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using SecKey.Core.Services;

namespace SecKey.App.Services;

public sealed record SecureBrowserSession(string Url, string Username, string Password);

public sealed record SecureBrowserBookmark(string Id, string Title, string Url);

public sealed class SecureBrowserService : IDisposable
{
    private const string GluetunImage = "qmcgaw/gluetun:v3.41.3";
    private const int MaximumVpnConfigurationBytes = 64 * 1024;
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true
    };

    private readonly string _root;
    private readonly string _resources;
    private readonly string _identity;
    private readonly string _project;
    private readonly Func<string, IReadOnlyList<string>, CancellationToken, TimeSpan?, Task<string>> _runProcess;
    private readonly SemaphoreSlim _sessionGate = new(1, 1);
    private readonly CancellationTokenSource _shutdown = new();
    private string? _browserUrl;
    private string? _dockerPath;

    public SecureBrowserService() : this(
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SecKey", "SecureBrowser"),
        ResolveResourcesDirectory(), RunProcessAsync)
    {
    }

    internal SecureBrowserService(
        string root,
        string resources,
        Func<string, IReadOnlyList<string>, CancellationToken, TimeSpan?, Task<string>> runProcess,
        string? dockerPath = null)
    {
        _root = root;
        _resources = resources;
        _runProcess = runProcess;
        _dockerPath = dockerPath;
        Directory.CreateDirectory(_root);
        Directory.CreateDirectory(Path.Combine(_root, "runtime"));

        var identityPath = Path.Combine(_root, "identity");
        if (!File.Exists(identityPath))
            WritePrivateFile(identityPath, Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant());

        _identity = File.ReadAllText(identityPath).Trim();
        if (!Regex.IsMatch(_identity, "^[a-f0-9]{32}$", RegexOptions.CultureInvariant))
            throw new InvalidOperationException("The secure browser local identity is invalid.");

        _project = "seckey-browser-" + _identity[..16];
    }

    public bool HasSession => File.Exists(ComposePath);
    public bool IsShuttingDown => _shutdown.IsCancellationRequested;
    public string DataDirectory => _root;
    public string? BrowserUrl => _browserUrl;

    private string ComposePath => Path.Combine(_root, "runtime", "browse.json");

    public async Task<string> GetDiagnosticsAsync(CancellationToken cancellationToken = default)
    {
        var lines = new List<string>
        {
            $"Windows {Environment.OSVersion.Version} ({System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture})",
            $"Resources: {_resources}",
            $"Data: {_root}"
        };

        try
        {
            var docker = await ResolveDockerAsync(cancellationToken);
            lines.Add($"Docker CLI: {docker}");
            lines.Add("Docker OS: " + await _runProcess(docker, ["info", "--format", "{{.OSType}}"], cancellationToken, null));
            lines.Add("Docker engine: " + await _runProcess(
                docker,
                ["version", "--format", "{{.Server.Version}}"],
                cancellationToken, null));
            lines.Add("Docker daemon is responsive.");
        }
        catch (Exception ex)
        {
            lines.Add("Docker check failed: " + Redact(ex.Message));
        }

        var required = new[]
        {
            "browser/Dockerfile", "browser/seccomp.json", "browser/start.sh",
            "gateway/Dockerfile", "gateway/proxy.py", "guard/Dockerfile", "guard/start.sh"
        };
        var missing = required.Where(file => !File.Exists(Path.Combine(_resources, file))).ToArray();
        lines.Add(missing.Length == 0
            ? "Bundled browser resources are complete."
            : "Missing browser resources: " + string.Join(", ", missing));

        return string.Join(Environment.NewLine, lines);
    }

    public async Task<string> PrepareAsync(CancellationToken cancellationToken = default)
    {
        var docker = await ResolveDockerAsync(cancellationToken);
        await EnsureSupportedDockerAsync(docker, cancellationToken);

        await RunDockerAsync(
            docker,
            ["build", "--pull", "-t", "seckey-secure-browser:0.1",
                "-f", Path.Combine(_resources, "browser", "Dockerfile"), _resources],
            cancellationToken,
            TimeSpan.FromMinutes(30));
        await RunDockerAsync(
            docker,
            ["build", "--pull", "-t", "seckey-secure-gateway:0.1",
                "-f", Path.Combine(_resources, "gateway", "Dockerfile"),
                Path.Combine(_resources, "gateway")],
            cancellationToken,
            TimeSpan.FromMinutes(30));
        await RunDockerAsync(
            docker,
            ["build", "--pull", "-t", "seckey-secure-guard:0.1",
                "-f", Path.Combine(_resources, "guard", "Dockerfile"),
                Path.Combine(_resources, "guard")],
            cancellationToken,
            TimeSpan.FromMinutes(30));

        return "Secure browser, Tor gateway, and firewall-guard images are ready.";
    }

    public async Task<SecureBrowserSession> StartAsync(
        string transport,
        string? vpnConfigurationPath,
        CancellationToken cancellationToken = default)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _shutdown.Token);
        await _sessionGate.WaitAsync(linked.Token);
        try
        {
            return await StartSessionAsync(transport, vpnConfigurationPath, linked.Token);
        }
        finally
        {
            _sessionGate.Release();
        }
    }

    private async Task<SecureBrowserSession> StartSessionAsync(
        string transport,
        string? vpnConfigurationPath,
        CancellationToken cancellationToken)
    {
        if (transport is not ("ordinary" or "snowflake"))
            throw new ArgumentException("Choose ordinary Tor or Snowflake.", nameof(transport));
        if (HasSession)
            throw new InvalidOperationException("A secure browser session already exists. Stop or wipe it before starting another.");

        var docker = await ResolveDockerAsync(cancellationToken);
        await EnsureSupportedDockerAsync(docker, cancellationToken);

        var password = Convert.ToBase64String(RandomNumberGenerator.GetBytes(24))
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
        var manifest = await BuildComposeManifestAsync(
            docker,
            transport,
            vpnConfigurationPath,
            password,
            cancellationToken);

        WritePrivateFile(
            ComposePath,
            JsonSerializer.Serialize(manifest.Manifest, JsonOptions));

        try
        {
            await ComposeAsync(docker, "up", "-d", "--wait", "--wait-timeout", "90", cancellationToken, TimeSpan.FromMinutes(10));
            await WaitForViewerAsync(manifest.ViewPort, password, cancellationToken);
            await VerifyTorAsync(docker, manifest.ProxyPort, cancellationToken);

            _browserUrl = $"http://127.0.0.1:{manifest.ViewPort}/index.html";
            return new SecureBrowserSession(_browserUrl, "researcher", password);
        }
        catch (Exception startException)
        {
            try
            {
                await StopWithDockerAsync(docker, CancellationToken.None);
            }
            catch (Exception cleanupException)
            {
                throw new AggregateException(
                    "Secure browser startup failed and its partially created session could not be cleaned up.",
                    startException,
                    cleanupException);
            }
            throw;
        }
    }

    public async Task<string> RefreshStatusAsync(CancellationToken cancellationToken = default)
    {
        if (!HasSession)
            return "Browser stopped. Bookmarks are retained.";

        try
        {
            var docker = await ResolveDockerAsync(cancellationToken);
            var output = await ComposeAsync(docker, "ps", "--format", "json", cancellationToken);
            if (string.IsNullOrWhiteSpace(output))
                return "A stale secure-browser runtime exists. Stop or wipe it before starting again.";

            var running = _browserUrl is not null ? $"running at {_browserUrl}" : "running; credentials are available only in this launch";
            return $"Browser {running}. All research traffic is routed through Tor; no direct fallback is enabled.";
        }
        catch (Exception ex)
        {
            return "Unable to query browser status: " + Redact(ex.Message);
        }
    }

    public async Task<string> StopAsync(CancellationToken cancellationToken = default)
    {
        await _sessionGate.WaitAsync(cancellationToken);
        try
        {
            if (!HasSession)
            {
                _browserUrl = null;
                return "Secure browser is already stopped.";
            }

            var docker = await ResolveDockerAsync(cancellationToken);
            await StopWithDockerAsync(docker, cancellationToken);
            return "Secure browser stopped. Its disposable profile and downloads were removed; bookmarks were retained.";
        }
        finally
        {
            _sessionGate.Release();
        }
    }

    public async Task ShutdownAsync()
    {
        _shutdown.Cancel();
        await StopAsync();
    }

    public void Dispose()
    {
        _shutdown.Dispose();
        _sessionGate.Dispose();
    }

    public Task<string> WipeAsync(CancellationToken cancellationToken = default) => StopAsync(cancellationToken);

    public void OpenBrowser()
    {
        if (string.IsNullOrWhiteSpace(_browserUrl))
            throw new InvalidOperationException("Start a secure browser session first.");

        Process.Start(new ProcessStartInfo
        {
            FileName = _browserUrl,
            UseShellExecute = true
        });
    }

    public async Task OpenBookmarkAsync(string bookmarkId, CancellationToken cancellationToken = default)
    {
        var bookmark = LoadBookmarksInternal().FirstOrDefault(item => item.Id == bookmarkId)
            ?? throw new InvalidOperationException("Bookmark not found.");
        await OpenContainerUrlAsync(ValidatePublicHttpUrl(bookmark.Url), cancellationToken);
    }

    public async Task OpenTelegramWebAsync(CancellationToken cancellationToken = default)
        => await OpenContainerUrlAsync("https://web.telegram.org/k/", cancellationToken);

    public SecureBrowserBookmark AddBookmark(string title, string url)
    {
        title = title.Trim();
        if (title.Length is < 1 or > 200)
            throw new ArgumentException("Enter a bookmark title between 1 and 200 characters.", nameof(title));

        var normalizedUrl = ValidatePublicHttpUrl(url);
        var bookmarks = LoadBookmarksInternal();
        var bookmark = new SecureBrowserBookmark(Guid.NewGuid().ToString("N"), title, normalizedUrl);
        bookmarks.Add(bookmark);
        SaveBookmarks(bookmarks);
        return bookmark;
    }

    public void RemoveBookmark(string bookmarkId)
    {
        var bookmarks = LoadBookmarksInternal();
        if (bookmarks.RemoveAll(item => item.Id == bookmarkId) == 0)
            throw new InvalidOperationException("Bookmark not found.");
        SaveBookmarks(bookmarks);
    }

    public IReadOnlyList<SecureBrowserBookmark> ListBookmarks() => LoadBookmarksInternal();

    public static string ValidatePublicHttpUrl(string url)
    {
        if (string.IsNullOrWhiteSpace(url)
            || url.Length > 8192
            || url.Any(character => char.IsControl(character) || char.IsWhiteSpace(character))
            || url.Contains('\\', StringComparison.Ordinal))
        {
            throw new ArgumentException("Enter an HTTP(S) URL without whitespace or control characters.");
        }

        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)
            || !uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase)
                && !uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase)
            || string.IsNullOrWhiteSpace(uri.Host)
            || !string.IsNullOrWhiteSpace(uri.UserInfo)
            || !string.IsNullOrWhiteSpace(uri.IdnHost) && uri.IdnHost.Contains(' '))
        {
            throw new ArgumentException("Only HTTP(S) URLs without embedded credentials are allowed.");
        }

        if (!uri.IsDefaultPort && uri.Port is not (80 or 443))
            throw new ArgumentException("Only public web ports 80 and 443 are allowed.");

        var host = uri.IdnHost.TrimEnd('.');
        if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase)
            || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase)
            || host.EndsWith(".local", StringComparison.OrdinalIgnoreCase)
            || host.EndsWith(".lan", StringComparison.OrdinalIgnoreCase)
            || host.EndsWith(".internal", StringComparison.OrdinalIgnoreCase)
            || !host.Contains('.'))
        {
            throw new ArgumentException("Local or private destinations are not allowed.");
        }

        if (IPAddress.TryParse(host, out var address) && !PublicIpAddress.IsPublic(address))
        {
            throw new ArgumentException("Local or private destinations are not allowed.");
        }

        return uri.AbsoluteUri;
    }

    public static void ValidateVpnConfiguration(string path)
    {
        var fullPath = Path.GetFullPath(path);
        if (!File.Exists(fullPath))
            throw new ArgumentException("The selected WireGuard configuration does not exist.");
        var info = new FileInfo(fullPath);
        if (info.Length > MaximumVpnConfigurationBytes)
            throw new ArgumentException("Select a WireGuard configuration smaller than 64 KiB.");

        var text = File.ReadAllText(fullPath);
        if (!text.Contains("[Interface]", StringComparison.OrdinalIgnoreCase)
            || !text.Contains("PrivateKey", StringComparison.OrdinalIgnoreCase)
            || !text.Contains("[Peer]", StringComparison.OrdinalIgnoreCase)
            || !text.Contains("PublicKey", StringComparison.OrdinalIgnoreCase)
            || !text.Contains("Endpoint", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("A complete WireGuard configuration is required.");
        }

        if (Regex.IsMatch(text, @"(?im)^\s*(PreUp|PostUp|PreDown|PostDown)\s*="))
            throw new ArgumentException("WireGuard hook commands are forbidden.");

        var endpoint = Regex.Match(text, @"(?im)^\s*Endpoint\s*=\s*([0-9.]+):([0-9]+)\s*$");
        if (!endpoint.Success
            || !IPAddress.TryParse(endpoint.Groups[1].Value, out var address)
            || address.AddressFamily != AddressFamily.InterNetwork
            || !PublicIpAddress.IsPublic(address)
            || !int.TryParse(endpoint.Groups[2].Value, out var port)
            || port is < 1 or > 65535)
        {
            throw new ArgumentException("Use a public IPv4 VPN endpoint, not a hostname, private address, or loopback address.");
        }
    }

    private async Task<ComposeBuild> BuildComposeManifestAsync(
        string docker,
        string transport,
        string? vpnConfigurationPath,
        string password,
        CancellationToken cancellationToken)
    {
        var proxyPort = GetFreePort();
        var viewPort = GetFreePort();
        while (viewPort == proxyPort)
            viewPort = GetFreePort();

        var octet = RandomNumberGenerator.GetInt32(1, 255);
        var subnet = $"172.30.{octet}";
        var torIp = subnet + ".2";
        var common = new Dictionary<string, object?>
        {
            ["security_opt"] = new[] { "no-new-privileges:true" },
            ["cap_drop"] = new[] { "ALL" },
            ["read_only"] = true,
            ["pids_limit"] = 256,
            ["mem_limit"] = "512m",
            ["cpus"] = 2,
            ["tmpfs"] = new[]
            {
                "/tmp:rw,nosuid,nodev,size=256m,mode=1777",
                "/run:rw,nosuid,nodev,size=16m,mode=755"
            },
            ["logging"] = new { driver = "none" },
            ["restart"] = "no"
        };

        var gateway = new Dictionary<string, object?>(common)
        {
            ["image"] = "seckey-secure-gateway:0.1",
            ["networks"] = new Dictionary<string, object?>
            {
                ["private"] = new { aliases = new[] { "tor" }, ipv4_address = torIp },
                ["egress"] = new { }
            },
            ["ports"] = new[] { $"127.0.0.1:{proxyPort}:9050", $"127.0.0.1:{viewPort}:5800" },
            ["environment"] = new Dictionary<string, object?>
            {
                ["VIEW_FORWARD_HOST"] = subnet + ".3",
                ["TOR_TRANSPORT"] = transport,
                ["TOR_ALLOW_IP_SOCKS"] = "0"
            },
            ["healthcheck"] = new
            {
                test = new[] { "CMD", "test", "-s", "/tmp/tor/control_auth_cookie" },
                interval = "1s",
                timeout = "1s",
                retries = 30
            }
        };

        var services = new Dictionary<string, object?> { ["gateway"] = gateway };
        if (!string.IsNullOrWhiteSpace(vpnConfigurationPath))
        {
            ValidateVpnConfiguration(vpnConfigurationPath);
            var pinnedImage = await PinGluetunImageAsync(docker, cancellationToken);
            services["vpn"] = new Dictionary<string, object?>
            {
                ["image"] = pinnedImage,
                ["cap_add"] = new[] { "NET_ADMIN" },
                ["security_opt"] = new[] { "no-new-privileges:true" },
                ["devices"] = new[] { "/dev/net/tun:/dev/net/tun" },
                ["pids_limit"] = 256,
                ["mem_limit"] = "512m",
                ["environment"] = new Dictionary<string, object?>
                {
                    ["VPN_SERVICE_PROVIDER"] = "custom",
                    ["VPN_TYPE"] = "wireguard",
                    ["FIREWALL_INPUT_PORTS"] = "9050,5800",
                    ["DOT"] = "off",
                    ["DNS_ADDRESS"] = "1.1.1.1",
                    ["BLOCK_MALICIOUS"] = "off"
                },
                ["volumes"] = new[]
                {
                    new
                    {
                        type = "bind",
                        source = Path.GetFullPath(vpnConfigurationPath),
                        target = "/gluetun/wireguard/wg0.conf",
                        read_only = true
                    }
                },
                ["networks"] = new Dictionary<string, object?>
                {
                    ["private"] = new { aliases = new[] { "tor" }, ipv4_address = torIp },
                    ["egress"] = new { }
                },
                ["ports"] = gateway["ports"],
                ["logging"] = new { driver = "none" },
                ["restart"] = "no"
            };
            gateway.Remove("ports");
            gateway.Remove("networks");
            gateway["network_mode"] = "service:vpn";
            gateway["depends_on"] = new { vpn = new { condition = "service_healthy" } };
        }

        services["guard"] = new Dictionary<string, object?>(common)
        {
            ["image"] = "seckey-secure-guard:0.1",
            ["cap_add"] = new[] { "NET_ADMIN" },
            ["networks"] = new Dictionary<string, object?>
            {
                ["private"] = new { ipv4_address = subnet + ".3" }
            },
            ["environment"] = new Dictionary<string, object?> { ["TOR_IP"] = torIp },
            ["healthcheck"] = new
            {
                test = new[] { "CMD", "test", "-f", "/tmp/ready" },
                interval = "1s",
                timeout = "1s",
                retries = 10
            }
        };
        services["browser"] = new Dictionary<string, object?>(common)
        {
            ["image"] = "seckey-secure-browser:0.1",
            ["network_mode"] = "service:guard",
            ["security_opt"] = new[]
            {
                "no-new-privileges:true",
                "seccomp=" + Path.Combine(_resources, "browser", "seccomp.json")
            },
            ["depends_on"] = new { guard = new { condition = "service_healthy" } },
            ["mem_limit"] = "2g",
            ["shm_size"] = "512m",
            ["tmpfs"] = new[]
            {
                "/tmp:rw,nosuid,nodev,size=1g,mode=1777",
                "/run:rw,nosuid,nodev,size=16m,mode=755"
            },
            ["environment"] = new Dictionary<string, object?>
            {
                ["VIEW_PASSWORD"] = password,
                ["TOR_IP"] = torIp
            }
        };

        var manifest = new Dictionary<string, object?>
        {
            ["services"] = services,
            ["networks"] = new Dictionary<string, object?>
            {
                ["private"] = new
                {
                    @internal = true,
                    ipam = new { config = new[] { new { subnet = subnet + ".0/28" } } }
                },
                ["egress"] = new { }
            }
        };
        return new ComposeBuild(manifest, proxyPort, viewPort);
    }

    private async Task<string> PinGluetunImageAsync(string docker, CancellationToken cancellationToken)
    {
        await RunDockerAsync(docker, ["pull", GluetunImage], cancellationToken, TimeSpan.FromMinutes(30));
        var pinned = await RunDockerAsync(
            docker,
            ["image", "inspect", GluetunImage, "--format", "{{index .RepoDigests 0}}"],
            cancellationToken);
        if (!pinned.Contains("@sha256:", StringComparison.Ordinal))
            throw new InvalidOperationException("Could not pin the VPN image to a registry digest.");
        return pinned;
    }

    private async Task VerifyTorAsync(string docker, int proxyPort, CancellationToken cancellationToken)
    {
        var container = await ComposeAsync(docker, "ps", "-q", "gateway", cancellationToken);
        if (!Regex.IsMatch(container, "^[a-f0-9]{12,64}$", RegexOptions.CultureInvariant))
            throw new InvalidOperationException("The Tor gateway is not running.");

        const string probe = """
from pathlib import Path
import re, socket
with socket.create_connection(('127.0.0.1', 9051), timeout=5) as control:
    control.settimeout(5)
    stream = control.makefile('rb')
    cookie = Path('/tmp/tor/control_auth_cookie').read_bytes().hex()
    control.sendall(('AUTHENTICATE ' + cookie + '\r\n').encode())
    if stream.readline().strip() != b'250 OK':
        raise SystemExit('Tor control authentication failed')
    control.sendall(b'GETINFO status/bootstrap-phase\r\n')
    phase = stream.readline().decode('ascii')
    match = re.search(r'PROGRESS=(\d+)', phase)
    if not match:
        raise SystemExit('Tor did not report bootstrap progress')
    print(match.group(1))
""";

        var deadline = DateTime.UtcNow.AddMinutes(5);
        var progress = "0";
        while (DateTime.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();
            progress = await RunDockerAsync(
                docker,
                ["exec", container, "python3", "-c", probe],
                cancellationToken,
                TimeSpan.FromSeconds(15));
            if (progress == "100")
            {
                using var tcp = new TcpClient();
                await tcp.ConnectAsync(IPAddress.Loopback, proxyPort, cancellationToken);
                tcp.ReceiveTimeout = 5000;
                await tcp.GetStream().WriteAsync(new byte[] { 0x05, 0x01, 0x00 }, cancellationToken);
                var response = new byte[2];
                await tcp.GetStream().ReadExactlyAsync(response, cancellationToken);
                if (response is not [0x05, 0x00])
                    throw new InvalidOperationException("The Tor SOCKS listener failed its handshake.");
                return;
            }

            if (!int.TryParse(progress, out var value) || value is < 0 or >= 100)
                throw new InvalidOperationException("Tor reported invalid bootstrap progress.");
            await Task.Delay(TimeSpan.FromSeconds(3), cancellationToken);
        }

        throw new InvalidOperationException($"Tor bootstrap stalled at {progress}%. Browsing is blocked; there is no direct fallback.");
    }

    private static async Task WaitForViewerAsync(int port, string password, CancellationToken cancellationToken)
    {
        using var client = new HttpClient(new HttpClientHandler { UseProxy = false })
        {
            Timeout = TimeSpan.FromSeconds(3)
        };
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"researcher:{password}")));

        var deadline = DateTime.UtcNow.AddMinutes(2);
        while (DateTime.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                using var response = await client.GetAsync(
                    $"http://127.0.0.1:{port}/index.html",
                    cancellationToken);
                if (response.IsSuccessStatusCode)
                    return;
            }
            catch (HttpRequestException)
            {
            }
            catch (TaskCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
            }

            await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken);
        }

        throw new InvalidOperationException("The authenticated local browser viewer did not start.");
    }

    private async Task OpenContainerUrlAsync(string url, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(_browserUrl))
            throw new InvalidOperationException("Start the Tor browser before opening a destination.");
        var docker = await ResolveDockerAsync(cancellationToken);
        var container = await ComposeAsync(docker, "ps", "-q", "browser", cancellationToken);
        if (!Regex.IsMatch(container, "^[a-f0-9]{12,64}$", RegexOptions.CultureInvariant))
            throw new InvalidOperationException("The browser container is not running.");

        await RunDockerAsync(
            docker,
            ["exec", container, "chromium", "--disable-setuid-sandbox",
                "--user-data-dir=/tmp/profile", "--new-window", url],
            cancellationToken,
            TimeSpan.FromSeconds(30));
    }

    private async Task StopWithDockerAsync(string docker, CancellationToken cancellationToken)
    {
        if (!HasSession)
        {
            _browserUrl = null;
            return;
        }

        await ComposeAsync(
            docker,
            "down",
            "--volumes",
            "--remove-orphans",
            cancellationToken,
            TimeSpan.FromMinutes(2));
        File.Delete(ComposePath);
        _browserUrl = null;
    }

    private async Task<string> ComposeAsync(
        string docker,
        string command,
        CancellationToken cancellationToken,
        TimeSpan? timeout = null)
        => await ComposeAsync(docker, command, [], cancellationToken, timeout);

    private Task<string> ComposeAsync(
        string docker,
        string command,
        IReadOnlyList<string> trailing,
        CancellationToken cancellationToken,
        TimeSpan? timeout = null)
    {
        var arguments = new List<string>
        {
            "compose", "-p", _project, "-f", ComposePath, command
        };
        arguments.AddRange(trailing);
        return RunDockerAsync(docker, arguments, cancellationToken, timeout);
    }

    private Task<string> ComposeAsync(
        string docker,
        string command,
        string argument1,
        CancellationToken cancellationToken,
        TimeSpan? timeout = null)
        => ComposeAsync(docker, command, [argument1], cancellationToken, timeout);

    private Task<string> ComposeAsync(
        string docker,
        string command,
        string argument1,
        string argument2,
        CancellationToken cancellationToken,
        TimeSpan? timeout = null)
        => ComposeAsync(docker, command, [argument1, argument2], cancellationToken, timeout);

    private Task<string> ComposeAsync(
        string docker,
        string command,
        string argument1,
        string argument2,
        string argument3,
        string argument4,
        CancellationToken cancellationToken,
        TimeSpan? timeout = null)
        => ComposeAsync(docker, command, [argument1, argument2, argument3, argument4], cancellationToken, timeout);

    private async Task EnsureSupportedDockerAsync(string docker, CancellationToken cancellationToken)
    {
        var operatingSystem = await _runProcess(
            docker,
            ["info", "--format", "{{.OSType}}"],
            cancellationToken, null);
        if (!operatingSystem.Equals("linux", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Switch Docker Desktop to Linux containers before using the secure browser.");

        var versionText = await _runProcess(
            docker,
            ["version", "--format", "{{.Server.Version}}"],
            cancellationToken, null);
        if (!Version.TryParse(versionText.Split('-', 2)[0], out var version) || version.Major < 28)
            throw new InvalidOperationException("Docker Engine 28 or later is required.");
    }

    private async Task<string> ResolveDockerAsync(CancellationToken cancellationToken)
    {
        if (!string.IsNullOrWhiteSpace(_dockerPath))
        {
            await _runProcess(_dockerPath, ["version", "--format", "{{.Client.Version}}"], cancellationToken, null);
            return _dockerPath;
        }

        var candidates = new List<string>();
        var fromPath = FindExecutableOnPath("docker.exe");
        if (fromPath is not null)
            candidates.Add(fromPath);

        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        candidates.Add(Path.Combine(programFiles, "Docker", "Docker", "resources", "bin", "docker.exe"));
        candidates.Add(Path.Combine(localAppData, "Programs", "DockerDesktop", "resources", "bin", "docker.exe"));

        foreach (var candidate in candidates.Where(File.Exists).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                await _runProcess(candidate, ["version", "--format", "{{.Client.Version}}"], cancellationToken, null);
                _dockerPath = candidate;
                return candidate;
            }
            catch (InvalidOperationException)
            {
            }
        }

        throw new InvalidOperationException(
            "Docker Desktop is missing. Install it, enable Linux containers, and restart SecKey.");
    }

    private static string? FindExecutableOnPath(string name)
    {
        foreach (var directory in (Environment.GetEnvironmentVariable("PATH") ?? string.Empty)
                     .Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            var candidate = Path.Combine(directory.Trim('"'), name);
            if (File.Exists(candidate))
                return candidate;
        }
        return null;
    }

    private Task<string> RunDockerAsync(
        string docker,
        IReadOnlyList<string> arguments,
        CancellationToken cancellationToken,
        TimeSpan? timeout = null)
        => _runProcess(docker, arguments, cancellationToken, timeout);

    internal static async Task<string> RunProcessAsync(
        string executable,
        IReadOnlyList<string> arguments,
        CancellationToken cancellationToken,
        TimeSpan? timeout = null)
    {
        using var timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutSource.CancelAfter(timeout ?? TimeSpan.FromMinutes(5));
        var startInfo = new ProcessStartInfo
        {
            FileName = executable,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        foreach (var argument in arguments)
            startInfo.ArgumentList.Add(argument);

        var environmentPath = startInfo.Environment["PATH"] ?? string.Empty;
        startInfo.Environment["PATH"] =
            Path.GetDirectoryName(executable) + Path.PathSeparator + environmentPath;

        using var process = new Process { StartInfo = startInfo };
        try
        {
            if (!process.Start())
                throw new InvalidOperationException($"Could not start {Path.GetFileName(executable)}.");
            var stdout = process.StandardOutput.ReadToEndAsync();
            var stderr = process.StandardError.ReadToEndAsync();
            await process.WaitForExitAsync(timeoutSource.Token);
            var output = (await stdout).Trim();
            var error = (await stderr).Trim();
            if (process.ExitCode != 0)
            {
                var detail = string.IsNullOrWhiteSpace(error) ? output : error;
                if (detail.Length > 3000)
                    detail = detail[^3000..];
                throw new InvalidOperationException(
                    $"{Path.GetFileName(executable)} failed ({process.ExitCode}): {Redact(detail)}");
            }
            return output;
        }
        catch (OperationCanceledException ex)
        {
            try
            {
                if (!process.HasExited)
                {
                    process.Kill(entireProcessTree: true);
                    await process.WaitForExitAsync(CancellationToken.None);
                }
            }
            catch (InvalidOperationException) when (process.HasExited)
            {
            }
            catch (Exception stopException) when (stopException is InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                throw new AggregateException($"Could not stop {Path.GetFileName(executable)} after cancellation.", ex, stopException);
            }
            if (cancellationToken.IsCancellationRequested)
                throw;
            throw new TimeoutException($"{Path.GetFileName(executable)} timed out.", ex);
        }
        catch (System.ComponentModel.Win32Exception ex)
        {
            throw new InvalidOperationException($"{Path.GetFileName(executable)} could not be started: {ex.Message}", ex);
        }
    }

    private List<SecureBrowserBookmark> LoadBookmarksInternal()
    {
        var path = Path.Combine(_root, "bookmarks.json");
        if (!File.Exists(path))
            return [];

        try
        {
            var records = JsonSerializer.Deserialize<List<BookmarkRecord>>(
                File.ReadAllText(path),
                JsonOptions) ?? throw new JsonException("The bookmark collection is invalid.");
            return records.Select(record => new SecureBrowserBookmark(
                    record.Id ?? throw new JsonException("A bookmark ID is missing."),
                    record.Title ?? throw new JsonException("A bookmark title is missing."),
                    ValidatePublicHttpUrl(record.Url ?? throw new JsonException("A bookmark URL is missing."))))
                .ToList();
        }
        catch (Exception ex) when (ex is JsonException or IOException or ArgumentException)
        {
            throw new InvalidOperationException(
                "Bookmark storage is damaged or unreadable; nothing was overwritten.",
                ex);
        }
    }

    private void SaveBookmarks(IReadOnlyList<SecureBrowserBookmark> bookmarks)
    {
        var records = bookmarks.Select(item => new BookmarkRecord
        {
            Id = item.Id,
            Title = item.Title,
            Url = item.Url
        }).ToList();
        WritePrivateFile(
            Path.Combine(_root, "bookmarks.json"),
            JsonSerializer.Serialize(records, JsonOptions));
    }

    private static void WritePrivateFile(string path, string content)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var temporaryPath = path + ".new";
        File.WriteAllText(temporaryPath, content, new UTF8Encoding(false));
        File.Move(temporaryPath, path, true);
    }

    private static string Redact(string message)
    {
        message = Regex.Replace(
            message,
            @"(?im)((?:private[_ -]?key|password|preshared[_ -]?key|token|secret)\s*[:=]\s*)\S+",
            "$1[redacted]");
        return message;
    }

    private static int GetFreePort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            return ((IPEndPoint)listener.LocalEndpoint).Port;
        }
        finally
        {
            listener.Stop();
        }
    }

    private static string ResolveResourcesDirectory()
    {
        var candidates = new[]
        {
            Path.Combine(AppContext.BaseDirectory, "Assets", "SecureBrowser"),
            Path.Combine(AppContext.BaseDirectory, "SecureBrowser")
        };
        return candidates.FirstOrDefault(Directory.Exists)
            ?? throw new DirectoryNotFoundException(
                "The secure browser container resources were not found in the application package.");
    }

    private sealed record ComposeBuild(
        Dictionary<string, object?> Manifest,
        int ProxyPort,
        int ViewPort);

    private sealed class BookmarkRecord
    {
        [JsonPropertyName("id")]
        public string? Id { get; init; }

        [JsonPropertyName("title")]
        public string? Title { get; init; }

        [JsonPropertyName("url")]
        public string? Url { get; init; }
    }
}
