using System.Diagnostics;
using System.Text.Json;
using SecKey.Core.Services.AgentDefense;
using Xunit;

namespace SecKey.Tests;

public sealed class AgentDefenseContainmentTests
{
    [Theory]
    [InlineData(false, 0)]
    [InlineData(true, 7)]
    public async Task Playbook_CollectsEveryPageBeforeOptionalContainment(bool execute, int expectedMutations)
    {
        var result = await RunPlaybookAsync("success", execute);

        Assert.True(result.Error is null, result.Error);
        Assert.Equal(2, result.SignInCount);
        Assert.Equal(expectedMutations, result.Mutations.Length);
        Assert.Contains("UserAuthenticationMethod.Read.All", result.Scopes);
        if (execute)
        {
            Assert.Contains("PATCH servicePrincipal", result.Mutations);
            Assert.Contains("PATCH application", result.Mutations);
        }
    }

    [Theory]
    [InlineData("hostile")]
    [InlineData("repeated")]
    [InlineData("userinfo")]
    [InlineData("port")]
    [InlineData("malformed")]
    [InlineData("late_failure")]
    public async Task Playbook_StopsBeforeMutationWhenEvidenceCannotBeCollected(string scenario)
    {
        var result = await RunPlaybookAsync(scenario, execute: true);

        Assert.False(string.IsNullOrWhiteSpace(result.Error));
        Assert.Empty(result.Mutations);
        Assert.DoesNotContain(result.Requests, request => request.Contains("evil.example", StringComparison.Ordinal));
    }

    private static async Task<PlaybookResult> RunPlaybookAsync(string scenario, bool execute)
    {
        var root = Directory.CreateTempSubdirectory("seckey-containment-test-");
        var playbook = Path.Combine(root.FullName, "playbook.ps1");
        var harness = Path.Combine(root.FullName, "harness.ps1");
        var evidence = Path.Combine(root.FullName, "evidence");
        var output = Path.Combine(root.FullName, "result.json");
        try
        {
            await File.WriteAllTextAsync(playbook, AgentDefenseResponseGenerator.ContainmentPlaybook(new()
            {
                AppId = "11111111-2222-3333-4444-555555555555",
                UserPrincipalName = "admin@example.com"
            }));
            await File.WriteAllTextAsync(harness, Harness);
            var start = new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe"),
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            foreach (var argument in new[]
                     {
                         "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", harness,
                         "-Playbook", playbook, "-Evidence", evidence, "-Result", output,
                         "-Scenario", scenario, "-ExecuteFlag", execute.ToString()
                     })
                start.ArgumentList.Add(argument);

            using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not start test PowerShell.");
            var stdout = process.StandardOutput.ReadToEndAsync();
            var stderr = process.StandardError.ReadToEndAsync();
            try
            {
                await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(30));
            }
            catch (TimeoutException)
            {
                process.Kill(entireProcessTree: true);
                await process.WaitForExitAsync();
                throw;
            }
            var transcript = await stdout + await stderr;
            Assert.True(process.ExitCode == 0 && File.Exists(output), transcript);
            return JsonSerializer.Deserialize<PlaybookResult>(await File.ReadAllTextAsync(output))
                ?? throw new InvalidOperationException("The PowerShell test did not return results.");
        }
        finally
        {
            root.Delete(recursive: true);
        }
    }

    private sealed record PlaybookResult(string? Error, string[] Mutations, string[] Requests, string[] Scopes, int SignInCount);

    private const string Harness = """
param($Playbook, $Evidence, $Result, $Scenario, $ExecuteFlag)
$ErrorActionPreference = 'Stop'
$global:mutations = [System.Collections.Generic.List[string]]::new()
$global:requests = [System.Collections.Generic.List[string]]::new()
$global:scopes = @()
function Get-Module { param([switch]$ListAvailable, $Name) return @{ Name = $Name } }
function Connect-MgGraph { param([string[]]$Scopes, [switch]$NoWelcome) $global:scopes = $Scopes }
function Get-MgServicePrincipal {
    param($Filter, [switch]$All, $ServicePrincipalId, $Property)
    if ($ServicePrincipalId) {
        return [pscustomobject]@{ PasswordCredentials = @([pscustomobject]@{ KeyId = 'sp-secret' }); KeyCredentials = @([pscustomobject]@{ KeyId = 'sp-cert' }) }
    }
    return [pscustomobject]@{ Id = 'sp-id'; DisplayName = 'Synthetic SP' }
}
function Get-MgApplication {
    param($Filter, [switch]$All, $ApplicationId, $Property)
    if ($ApplicationId) {
        return [pscustomobject]@{ PasswordCredentials = @([pscustomobject]@{ KeyId = 'app-secret' }); KeyCredentials = @([pscustomobject]@{ KeyId = 'app-cert' }) }
    }
    return [pscustomobject]@{ Id = 'app-id' }
}
function Get-MgRoleManagementDirectoryRoleAssignment { param($Filter, [switch]$All) return @() }
function Get-MgServicePrincipalAppRoleAssignment { param($ServicePrincipalId, [switch]$All) return @() }
function Get-MgServicePrincipalOauth2PermissionGrant { param($ServicePrincipalId, [switch]$All) return @() }
function Get-MgServicePrincipalOwner { param($ServicePrincipalId, [switch]$All) return @() }
function Get-MgApplicationFederatedIdentityCredential {
    param($ApplicationId, [switch]$All)
    return [pscustomobject]@{ Id = 'federated-id'; Name = 'test'; Issuer = 'test' }
}
function Get-MgUser {
    param($UserId, $Property)
    return [pscustomobject]@{ Id = 'user-id'; UserPrincipalName = $UserId }
}
function Get-MgUserAuthenticationMethod { param($UserId, [switch]$All) return @() }
function Add-Mutation([string]$Name) {
    foreach ($file in @('servicePrincipalSignIns.json', 'directoryAuditsForServicePrincipal.json',
                         'federatedIdentityCredentials.json', 'userAuthenticationMethods.json', 'userSignIns.json')) {
        if (-not (Test-Path -LiteralPath (Join-Path $Evidence $file))) { throw "Mutation before evidence: $file" }
    }
    $global:mutations.Add($Name)
}
function Update-MgServicePrincipal { param($ServicePrincipalId, $AccountEnabled) Add-Mutation 'disable SP' }
function Remove-MgServicePrincipalPassword { param($ServicePrincipalId, $KeyId) Add-Mutation 'remove SP password' }
function Remove-MgApplicationPassword { param($ApplicationId, $KeyId) Add-Mutation 'remove app password' }
function Remove-MgApplicationFederatedIdentityCredential { param($ApplicationId, $FederatedIdentityCredentialId) Add-Mutation 'remove federation' }
function Revoke-MgUserSignInSession { param($UserId) Add-Mutation 'revoke session' }
function Invoke-MgGraphRequest {
    param($Method, $OutputType, $Uri, $ContentType, $Body)
    if ($Method -eq 'PATCH') {
        if ($Body -ne '{"keyCredentials":[]}') { throw 'Unexpected certificate removal body.' }
        if ($Uri -like '*/servicePrincipals/*') { Add-Mutation 'PATCH servicePrincipal' }
        else { Add-Mutation 'PATCH application' }
        return
    }
    $global:requests.Add($Uri)
    if ($Scenario -eq 'late_failure' -and $Uri -like '*userId*') { throw 'Synthetic user evidence failure.' }
    if ($Uri -like '*beta/auditLogs/signIns*') {
        if ($Uri -like '*skiptoken=next*') {
            return [pscustomobject]@{ value = @([pscustomobject]@{ id = 'page-two' }) }
        }
        if ($Scenario -eq 'malformed') { return [pscustomobject]@{ missing = @() } }
        $next = switch ($Scenario) {
            'hostile' { 'https://graph.microsoft.com.evil.example/steal' }
            'repeated' { $Uri }
            'userinfo' { 'https://user@graph.microsoft.com/v1.0/items' }
            'port' { 'https://graph.microsoft.com:8443/v1.0/items' }
            default { 'https://graph.microsoft.com/beta/auditLogs/signIns?$skiptoken=next' }
        }
        return [pscustomobject]@{ value = @([pscustomobject]@{ id = 'page-one' }); '@odata.nextLink' = $next }
    }
    return [pscustomobject]@{ value = @([pscustomobject]@{ id = 'other-evidence' }) }
}
$errorMessage = $null
try {
    if ($ExecuteFlag -eq 'True') { & $Playbook -EvidencePath $Evidence -Execute }
    else { & $Playbook -EvidencePath $Evidence }
}
catch { $errorMessage = $_.Exception.Message }
$signInCount = 0
$signInPath = Join-Path $Evidence 'servicePrincipalSignIns.json'
if (Test-Path -LiteralPath $signInPath) {
    $signIns = Get-Content -LiteralPath $signInPath -Raw | ConvertFrom-Json
    $signInCount = @($signIns).Count
}
[pscustomobject]@{
    Error = $errorMessage
    Mutations = $global:mutations.ToArray()
    Requests = $global:requests.ToArray()
    Scopes = $global:scopes
    SignInCount = $signInCount
} | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $Result -Encoding UTF8
""";
}
