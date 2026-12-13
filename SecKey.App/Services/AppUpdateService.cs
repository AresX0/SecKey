using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace SecKey.App.Services;

public sealed record AppUpdateAsset(string Name, string DownloadUrl, long Size, string? Sha256);

public sealed record AppReleaseInfo(
    string Tag,
    Version Version,
    string Title,
    string HtmlUrl,
    string Notes,
    IReadOnlyList<AppUpdateAsset> Assets);

public sealed record AppUpdateCheckResult(bool IsUpdateAvailable, Version CurrentVersion, AppReleaseInfo? Release, string Message);

public sealed record AppUpdateInstallResult(bool Started, string Message);

public sealed class AppUpdateService
{
    private const string RepoOwner = "AresX0";
    private const string RepoName = "SecKey";
    private const string ReleasesLatestUrl = $"https://api.github.com/repos/{RepoOwner}/{RepoName}/releases/latest";
    private const string ReleasesListUrl = $"https://api.github.com/repos/{RepoOwner}/{RepoName}/releases?per_page=20";

    public async Task<AppUpdateCheckResult> CheckForUpdateAsync(CancellationToken ct = default)
    {
        var currentVersion = GetCurrentVersion();

        try
        {
            using var http = CreateGitHubClient();
            var release = await ResolveLatestReleaseAsync(http, ct);
            if (release is null)
            {
                return new AppUpdateCheckResult(false, currentVersion, null, "No usable release metadata was found from GitHub.");
            }

            var updateAvailable = release.Version > currentVersion;
            var message = updateAvailable
                ? $"Update available: {release.Version} (current {currentVersion})."
                : $"SecKey is up to date ({currentVersion}).";

            return new AppUpdateCheckResult(updateAvailable, currentVersion, release, message);
        }
        catch (HttpRequestException ex) when (ex.StatusCode == System.Net.HttpStatusCode.NotFound)
        {
            return new AppUpdateCheckResult(false, currentVersion, null,
                "Update metadata was not found (HTTP 404). If this repository is private, set GITHUB_TOKEN or SECKEY_GITHUB_TOKEN for authenticated update checks.");
        }
        catch (Exception ex)
        {
            return new AppUpdateCheckResult(false, currentVersion, null, $"Update check failed: {ex.Message}");
        }
    }

    public async Task<AppUpdateInstallResult> StartUpdateAsync(AppReleaseInfo release, CancellationToken ct = default)
    {
        var preferredAsset = PickInstallAsset(release.Assets);
        if (preferredAsset is null)
        {
            return new AppUpdateInstallResult(false, "No installable asset was found in the release. Open release page to update manually.");
        }

        var tempDir = Path.Combine(Path.GetTempPath(), "SecKey", "Updates", release.Tag);
        Directory.CreateDirectory(tempDir);
        var downloadPath = Path.Combine(tempDir, preferredAsset.Name);
        var partialPath = downloadPath + ".partial";
        File.Delete(partialPath);
        if (preferredAsset.Size > 2L * 1024 * 1024 * 1024)
            return new AppUpdateInstallResult(false, "The release installer exceeds the 2 GiB safety limit.");

        using (var http = new HttpClient())
        {
            http.DefaultRequestHeaders.UserAgent.ParseAdd("SecKey.App/Updater");
            using var response = await http.GetAsync(preferredAsset.DownloadUrl, ct);
            response.EnsureSuccessStatusCode();
            await using var src = await response.Content.ReadAsStreamAsync(ct);
            await using var dst = File.Create(partialPath);
            await src.CopyToAsync(dst, ct);
        }

        if (!TryNormalizeSha256(preferredAsset.Sha256, out var expectedHash))
        {
            File.Delete(partialPath);
            return new AppUpdateInstallResult(
                false,
                "The release installer does not contain a GitHub-provided SHA-256 digest. Automatic update is blocked.");
        }

        var actualHash = await ComputeSha256Async(partialPath, ct);
        if (!actualHash.Equals(expectedHash, StringComparison.OrdinalIgnoreCase))
        {
            File.Delete(partialPath);
            return new AppUpdateInstallResult(
                false,
                "Downloaded installer checksum did not match the release asset digest. The file was not executed.");
        }

        if (preferredAsset.Size > 0 && new FileInfo(partialPath).Length != preferredAsset.Size)
        {
            File.Delete(partialPath);
            return new AppUpdateInstallResult(
                false,
                "Downloaded installer size did not match the release metadata. The file was not executed.");
        }

        File.Move(partialPath, downloadPath, true);
        var ext = Path.GetExtension(downloadPath).ToLowerInvariant();
        if (ext is ".msi" or ".exe")
        {
            var signer = await GetTrustedSignerIdentityAsync(downloadPath, ct);
            var expectedSigner = await GetExpectedSignerIdentityAsync(ct);
            if (string.IsNullOrWhiteSpace(signer)
                || string.IsNullOrWhiteSpace(expectedSigner)
                || !string.Equals(signer, expectedSigner, StringComparison.OrdinalIgnoreCase))
            {
                File.Delete(downloadPath);
                return new AppUpdateInstallResult(
                    false,
                    "The installer is not signed by SecKey's trusted publisher. The file was not executed.");
            }

            Process.Start(new ProcessStartInfo
            {
                FileName = downloadPath,
                UseShellExecute = true
            });

            return new AppUpdateInstallResult(true, "Installer launched. SecKey will close so the update can continue.");
        }

        if (ext == ".zip")
        {
            File.Delete(downloadPath);
            return new AppUpdateInstallResult(
                false,
                "ZIP updates are disabled because they cannot carry an independently verified publisher signature. Install the signed release package manually.");
        }

        return new AppUpdateInstallResult(false, "Downloaded release asset type is not supported for automatic update.");
    }

    private static AppUpdateAsset? PickInstallAsset(IReadOnlyList<AppUpdateAsset> assets)
    {
        static bool HasExt(AppUpdateAsset asset, string ext) =>
            asset.Name.EndsWith(ext, StringComparison.OrdinalIgnoreCase);

        // ZIP updates are deliberately not eligible for automatic execution.
        return assets.FirstOrDefault(a => HasExt(a, ".msi") && a.Name.Contains("win-x64", StringComparison.OrdinalIgnoreCase))
            ?? assets.FirstOrDefault(a => HasExt(a, ".msi"))
            ?? assets.FirstOrDefault(a => HasExt(a, ".exe"));
    }

    private static HttpClient CreateGitHubClient()
    {
        var http = new HttpClient();
        http.DefaultRequestHeaders.UserAgent.ParseAdd("SecKey.App/UpdateChecker");

        var token = Environment.GetEnvironmentVariable("SECKEY_GITHUB_TOKEN")
            ?? Environment.GetEnvironmentVariable("GITHUB_TOKEN");

        if (!string.IsNullOrWhiteSpace(token))
        {
            http.DefaultRequestHeaders.Authorization =
                new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
        }

        return http;
    }

    private static async Task<AppReleaseInfo?> ResolveLatestReleaseAsync(HttpClient http, CancellationToken ct)
    {
        using var latestResponse = await http.GetAsync(ReleasesLatestUrl, ct);
        if (latestResponse.IsSuccessStatusCode)
        {
            var latestJson = await latestResponse.Content.ReadAsStringAsync(ct);
            using var latestDoc = JsonDocument.Parse(latestJson);
            return ParseRelease(latestDoc.RootElement);
        }

        // Some repos/channels return 404 for /latest. Fall back to /releases list and pick the best non-draft release.
        if (latestResponse.StatusCode != System.Net.HttpStatusCode.NotFound)
        {
            latestResponse.EnsureSuccessStatusCode();
        }

        using var listResponse = await http.GetAsync(ReleasesListUrl, ct);
        listResponse.EnsureSuccessStatusCode();

        var listJson = await listResponse.Content.ReadAsStringAsync(ct);
        using var listDoc = JsonDocument.Parse(listJson);
        if (listDoc.RootElement.ValueKind != JsonValueKind.Array)
            return null;

        AppReleaseInfo? bestStable = null;
        AppReleaseInfo? bestAny = null;

        foreach (var releaseNode in listDoc.RootElement.EnumerateArray())
        {
            if (releaseNode.TryGetProperty("draft", out var draftNode) && draftNode.ValueKind == JsonValueKind.True)
                continue;

            var parsed = ParseRelease(releaseNode);
            if (parsed is null)
                continue;

            if (bestAny is null || parsed.Version > bestAny.Version)
                bestAny = parsed;

            var isPrerelease = releaseNode.TryGetProperty("prerelease", out var prereleaseNode) && prereleaseNode.ValueKind == JsonValueKind.True;
            if (!isPrerelease && (bestStable is null || parsed.Version > bestStable.Version))
                bestStable = parsed;
        }

        return bestStable ?? bestAny;
    }

    private static AppReleaseInfo? ParseRelease(JsonElement root)
    {
        var tag = root.TryGetProperty("tag_name", out var tagNode) ? (tagNode.GetString() ?? string.Empty) : string.Empty;
        if (!TryParseVersionFromTag(tag, out var latestVersion))
            return null;

        var title = root.TryGetProperty("name", out var nameNode) ? (nameNode.GetString() ?? tag) : tag;
        var htmlUrl = root.TryGetProperty("html_url", out var urlNode) ? (urlNode.GetString() ?? string.Empty) : string.Empty;
        var notes = root.TryGetProperty("body", out var bodyNode) ? (bodyNode.GetString() ?? string.Empty) : string.Empty;

        var assets = new List<AppUpdateAsset>();
        if (root.TryGetProperty("assets", out var assetsNode) && assetsNode.ValueKind == JsonValueKind.Array)
        {
            foreach (var asset in assetsNode.EnumerateArray())
            {
                var assetName = asset.TryGetProperty("name", out var assetNameNode)
                    ? (assetNameNode.GetString() ?? string.Empty)
                    : string.Empty;
                var assetUrl = asset.TryGetProperty("browser_download_url", out var assetUrlNode)
                    ? (assetUrlNode.GetString() ?? string.Empty)
                    : string.Empty;
                var assetSize = asset.TryGetProperty("size", out var assetSizeNode) && assetSizeNode.TryGetInt64(out var size)
                    ? size
                    : 0L;
                var digest = asset.TryGetProperty("digest", out var digestNode)
                    ? digestNode.GetString()
                    : null;

                if (!string.IsNullOrWhiteSpace(assetName) && !string.IsNullOrWhiteSpace(assetUrl))
                {
                    assets.Add(new AppUpdateAsset(assetName, assetUrl, assetSize, digest));
                }
            }
        }

        return new AppReleaseInfo(tag, latestVersion, title, htmlUrl, notes, assets);
    }

    private static bool TryNormalizeSha256(string? value, out string normalized)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(value))
            return false;
        var candidate = value.Trim();
        if (candidate.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase))
            candidate = candidate[7..];
        if (!System.Text.RegularExpressions.Regex.IsMatch(candidate, "^[a-fA-F0-9]{64}$"))
            return false;
        normalized = candidate.ToLowerInvariant();
        return true;
    }

    private static async Task<string> ComputeSha256Async(string filePath, CancellationToken ct)
    {
        await using var stream = new FileStream(
            filePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            81920,
            FileOptions.SequentialScan | FileOptions.Asynchronous);
        var hash = await SHA256.HashDataAsync(stream, ct);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static async Task<string?> GetExpectedSignerIdentityAsync(CancellationToken ct)
    {
        var installedExecutable = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(installedExecutable))
            return null;

        var installedIdentity = await GetTrustedSignerIdentityAsync(installedExecutable, ct);
        if (string.IsNullOrWhiteSpace(installedIdentity))
            return null;

        var identityParts = installedIdentity.Split('\n', 2);
        if (identityParts.Length != 2)
            return null;

        var configuredIssuer = Environment.GetEnvironmentVariable("SECKEY_UPDATE_PUBLISHER_ISSUER");
        var configuredSubject = Environment.GetEnvironmentVariable("SECKEY_UPDATE_PUBLISHER_SUBJECT");
        var expectedIssuer = string.IsNullOrWhiteSpace(configuredIssuer) ? identityParts[0] : configuredIssuer.Trim();
        var expectedSubject = string.IsNullOrWhiteSpace(configuredSubject) ? identityParts[1] : configuredSubject.Trim();
        return $"{expectedIssuer}\n{expectedSubject}";
    }

    private static async Task<string?> GetTrustedSignerIdentityAsync(string filePath, CancellationToken ct)
    {
        const string script = """
$signature = Get-AuthenticodeSignature -LiteralPath $env:SECKEY_UPDATE_CANDIDATE
if ($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate) {
    exit 3
}
[Console]::Out.Write($signature.SignerCertificate.Issuer + "`n" + $signature.SignerCertificate.Subject)
""";
        var startInfo = new ProcessStartInfo
        {
            FileName = "powershell.exe",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        startInfo.ArgumentList.Add("-NoLogo");
        startInfo.ArgumentList.Add("-NoProfile");
        startInfo.ArgumentList.Add("-NonInteractive");
        startInfo.ArgumentList.Add("-ExecutionPolicy");
        startInfo.ArgumentList.Add("Bypass");
        startInfo.ArgumentList.Add("-Command");
        startInfo.ArgumentList.Add(script);
        startInfo.Environment["SECKEY_UPDATE_CANDIDATE"] = Path.GetFullPath(filePath);

        using var process = new Process { StartInfo = startInfo };
        process.Start();
        var outputTask = process.StandardOutput.ReadToEndAsync(ct);
        var errorTask = process.StandardError.ReadToEndAsync(ct);
        await process.WaitForExitAsync(ct);
        var output = (await outputTask).Trim();
        await errorTask;
        return process.ExitCode == 0 && !string.IsNullOrWhiteSpace(output) ? output : null;
    }

    private static Version GetCurrentVersion()
    {
        var executablePath = Environment.ProcessPath ?? Assembly.GetEntryAssembly()?.Location;
        if (!string.IsNullOrWhiteSpace(executablePath) && File.Exists(executablePath))
        {
            var fileVersion = FileVersionInfo.GetVersionInfo(executablePath).FileVersion;
            if (Version.TryParse(fileVersion, out var parsedVersion))
                return parsedVersion;
        }

        var entry = Assembly.GetEntryAssembly();
        if (entry?.GetName().Version is { } v)
            return v;

        return new Version(0, 0, 0, 0);
    }

    private static bool TryParseVersionFromTag(string tag, out Version version)
    {
        version = new Version(0, 0, 0, 0);
        if (string.IsNullOrWhiteSpace(tag))
            return false;

        var normalized = tag.Trim().TrimStart('v', 'V');
        var suffixIndex = normalized.IndexOf('-');
        if (suffixIndex > 0)
            normalized = normalized[..suffixIndex];

        if (Version.TryParse(normalized, out var parsed))
        {
            version = parsed;
            return true;
        }

        return false;
    }
}