using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace SecKey.Core.Services.AgentDefense;

public sealed class ContainmentPlaybookOptions
{
    /// <summary>Application (client) ID of the suspected compromised app. Optional.</summary>
    public string? AppId { get; set; }
    /// <summary>UPN of a suspected compromised user. Optional.</summary>
    public string? UserPrincipalName { get; set; }
    /// <summary>Exact attacker IPs to block via named location (single addresses only - never whole ASNs).</summary>
    public IList<string> BlockIps { get; set; } = [];
    public int EvidenceLookbackDays { get; set; } = 30;
}

/// <summary>
/// Response automation: Sentinel analytics-rule export and a pre-approved, evidence-first containment playbook.
/// All user input is strictly validated so it can be embedded in generated scripts without injection.
/// </summary>
public static partial class AgentDefenseResponseGenerator
{
    [GeneratedRegex(@"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", RegexOptions.CultureInvariant)]
    private static partial Regex GuidRegex();

    [GeneratedRegex(@"^[A-Za-z0-9._%+\-#]{1,64}@[A-Za-z0-9.\-]{1,190}\.[A-Za-z]{2,63}$", RegexOptions.CultureInvariant)]
    private static partial Regex UpnRegex();

    [GeneratedRegex(@"^[A-Za-z0-9\-]{1,90}$", RegexOptions.CultureInvariant)]
    private static partial Regex WorkspaceRegex();

    /// <summary>
    /// ARM template with one Scheduled analytics rule per Sentinel query. Rules deploy disabled by default so the SOC
    /// can tune thresholds; set rulesEnabled=true at deployment once validated.
    /// </summary>
    public static string SentinelAnalyticsRulesTemplate(IEnumerable<HuntingQuery> queries)
    {
        var sentinel = queries.Where(q => q.Platform.Contains("Sentinel", StringComparison.OrdinalIgnoreCase)).ToList();
        if (sentinel.Count == 0) throw new ArgumentException("No Microsoft Sentinel queries were selected.");

        var resources = new JsonArray();
        foreach (var q in sentinel)
        {
            resources.Add(new JsonObject
            {
                ["type"] = "Microsoft.OperationalInsights/workspaces/providers/alertRules",
                ["apiVersion"] = "2024-03-01",
                ["name"] = $"[concat(parameters('workspaceName'), '/Microsoft.SecurityInsights/', guid(parameters('workspaceName'), '{EscapeArm(q.Title)}'))]",
                ["kind"] = "Scheduled",
                ["properties"] = new JsonObject
                {
                    ["displayName"] = "SecKey ARTEX - " + q.Title,
                    ["description"] = q.Description,
                    ["severity"] = "Medium",
                    ["enabled"] = "[parameters('rulesEnabled')]",
                    ["query"] = q.Kql.Trim(),
                    ["queryFrequency"] = "PT1H",
                    ["queryPeriod"] = "P1D",
                    ["triggerOperator"] = "GreaterThan",
                    ["triggerThreshold"] = 0,
                    ["suppressionDuration"] = "PT5H",
                    ["suppressionEnabled"] = false,
                    ["tactics"] = new JsonArray(),
                    ["incidentConfiguration"] = new JsonObject
                    {
                        ["createIncident"] = true,
                        ["groupingConfiguration"] = new JsonObject
                        {
                            ["enabled"] = true, ["reopenClosedIncident"] = false, ["lookbackDuration"] = "PT5H",
                            ["matchingMethod"] = "AllEntities"
                        }
                    }
                }
            });
        }

        var template = new JsonObject
        {
            ["$schema"] = "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
            ["contentVersion"] = "1.0.0.0",
            ["metadata"] = new JsonObject { ["description"] = "SecKey AI agent (ARTEX) behavioural detections. Deploy to the Sentinel workspace resource group." },
            ["parameters"] = new JsonObject
            {
                ["workspaceName"] = new JsonObject { ["type"] = "string", ["metadata"] = new JsonObject { ["description"] = "Log Analytics workspace with Microsoft Sentinel enabled." } },
                ["rulesEnabled"] = new JsonObject { ["type"] = "bool", ["defaultValue"] = false }
            },
            ["resources"] = resources
        };
        return template.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
    }

    private static string EscapeArm(string value) => value.Replace("'", "''", StringComparison.Ordinal).Replace("[", "", StringComparison.Ordinal).Replace("]", "", StringComparison.Ordinal);

    public static void Validate(ContainmentPlaybookOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var hasApp = !string.IsNullOrWhiteSpace(options.AppId);
        var hasUser = !string.IsNullOrWhiteSpace(options.UserPrincipalName);
        if (!hasApp && !hasUser && options.BlockIps.Count == 0)
            throw new ArgumentException("Provide an application ID, a user principal name, and/or IPs to block.");
        if (hasApp && !GuidRegex().IsMatch(options.AppId!.Trim()))
            throw new ArgumentException("Application ID must be a GUID.");
        if (hasUser && !UpnRegex().IsMatch(options.UserPrincipalName!.Trim()))
            throw new ArgumentException("User principal name is not valid (letters, digits, . _ % + - # and a domain only).");
        if (options.BlockIps.Count > 50)
            throw new ArgumentException("Block at most 50 exact IPs; agents rotate addresses, so rely on behaviour rules beyond that.");
        foreach (var ip in options.BlockIps)
            if (!IPAddress.TryParse(ip.Trim(), out var parsed) || !PublicIpAddress.IsPublic(parsed))
                throw new ArgumentException($"'{ip}' is not a valid public IP address.");
        if (options.EvidenceLookbackDays is < 1 or > 30)
            throw new ArgumentException("Evidence lookback must be between 1 and 30 days.");
    }

    /// <summary>
    /// Microsoft Graph PowerShell playbook. Runs in dry-run mode unless -Execute is passed. Order: preserve evidence,
    /// then disable, remove credentials, revoke sessions, and add report-only Conditional Access blocks.
    /// </summary>
    public static string ContainmentPlaybook(ContainmentPlaybookOptions options)
    {
        Validate(options);
        var appId = options.AppId?.Trim().ToLowerInvariant() ?? "";
        var upn = options.UserPrincipalName?.Trim() ?? "";
        var cidrs = options.BlockIps.Select(ip => IPAddress.Parse(ip.Trim()))
            .Select(ip => ip.ToString() + (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? "/128" : "/32"))
            .Distinct().ToList();

        var sb = new StringBuilder();
        sb.AppendLine($$"""
<#
.SYNOPSIS
  SecKey AI-agent (ARTEX) containment playbook - generated {{DateTimeOffset.UtcNow:u}}.
.DESCRIPTION
  Evidence first, then containment. Dry run by default; pass -Execute to make changes.
  Review with a second administrator before running (pre-approved containment runbook).
  Issued access tokens remain valid until expiry (typically <= 1 hour) after credentials are removed.
#>
[CmdletBinding()]
param(
    [switch]$Execute,
    [switch]$DisableUser,
    [string]$EvidencePath = (Join-Path $PWD ("seckey-containment-" + (Get-Date -Format 'yyyyMMdd-HHmmss')))
)
$ErrorActionPreference = 'Stop'
$AppId = '{{appId}}'
$UserPrincipalName = '{{upn}}'
$BlockCidrs = @({{string.Join(", ", cidrs.Select(c => "'" + c + "'"))}})
$LookbackDays = {{options.EvidenceLookbackDays}}

function Step([string]$Message) { Write-Host "==> $Message" -ForegroundColor Cyan }
function Act([string]$Message, [scriptblock]$Action) {
    if ($Execute) { Write-Host "    [EXECUTE] $Message" -ForegroundColor Yellow; & $Action }
    else { Write-Host "    [DRY RUN] $Message" -ForegroundColor DarkGray }
}
function Save($Object, [string]$Name) {
    $json = if ($null -eq $Object) { 'null' } else { ConvertTo-Json -InputObject $Object -Depth 20 }
    Set-Content -Path (Join-Path $EvidencePath "$Name.json") -Value $json -Encoding utf8
}
function Get-GraphEvidence([string]$Uri) {
    $values = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    while ($Uri) {
        [uri]$next = $null
        if (-not [uri]::TryCreate($Uri, [UriKind]::Absolute, [ref]$next) -or
            $next.Scheme -ne 'https' -or $next.Host -ne 'graph.microsoft.com' -or
            -not $next.IsDefaultPort -or $next.UserInfo) {
            throw "Refusing to follow an evidence link outside https://graph.microsoft.com."
        }
        if (-not $seen.Add($Uri)) { throw "Graph evidence pagination returned a repeated link." }
        $page = Invoke-MgGraphRequest -Method GET -OutputType PSObject -Uri $Uri
        if (-not $page.PSObject.Properties['value'] -or $null -eq $page.value) {
            throw "Graph evidence response did not contain a value collection."
        }
        foreach ($item in $page.value) { $values.Add($item) }
        $Uri = [string]$page.'@odata.nextLink'
    }
    return $values.ToArray()
}

$modules = @('Microsoft.Graph.Authentication','Microsoft.Graph.Applications','Microsoft.Graph.Users.Actions','Microsoft.Graph.Identity.SignIns','Microsoft.Graph.Identity.Governance')
if ($UserPrincipalName) { $modules += 'Microsoft.Graph.Users' }
foreach ($m in $modules) {
    if (-not (Get-Module -ListAvailable -Name $m)) { throw "Install-Module Microsoft.Graph -Scope CurrentUser (missing $m)" }
}
$scopes = @('Application.ReadWrite.All','AuditLog.Read.All','Directory.Read.All','RoleManagement.Read.Directory','Policy.Read.All','Policy.ReadWrite.ConditionalAccess','User.RevokeSessions.All','User.EnableDisableAccount.All')
if ($UserPrincipalName) { $scopes += 'UserAuthenticationMethod.Read.All' }
Connect-MgGraph -Scopes $scopes -NoWelcome
New-Item -ItemType Directory -Path $EvidencePath -Force | Out-Null
$since = (Get-Date).ToUniversalTime().AddDays(-$LookbackDays).ToString('yyyy-MM-ddTHH:mm:ssZ')
""");

        if (appId.Length > 0)
            sb.AppendLine("""

# ---------------- Application / service principal ----------------
Step "Preserving evidence for app $AppId"
$sp  = Get-MgServicePrincipal -Filter "appId eq '$AppId'" -All
$app = Get-MgApplication -Filter "appId eq '$AppId'" -All
if (-not $sp) { Write-Warning "No service principal for $AppId in this tenant." }
Save $sp  'servicePrincipal'
Save $app 'application'
if ($sp) {
    $spCredentials = Get-MgServicePrincipal -ServicePrincipalId $sp.Id -Property Id,PasswordCredentials,KeyCredentials
    Save $spCredentials 'servicePrincipalCredentials'
    Save @(Get-MgRoleManagementDirectoryRoleAssignment -Filter "principalId eq '$($sp.Id)'" -All) 'directoryRoleAssignments'
    Save @(Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $sp.Id -All) 'appRoleAssignments'
    Save @(Get-MgServicePrincipalOauth2PermissionGrant -ServicePrincipalId $sp.Id -All) 'oauth2PermissionGrants'
    Save @(Get-MgServicePrincipalOwner -ServicePrincipalId $sp.Id -All) 'servicePrincipalOwners'
    $signIns = @(Get-GraphEvidence ("https://graph.microsoft.com/beta/auditLogs/signIns?`$filter=createdDateTime ge $since and appId eq '$AppId' and signInEventTypes/any(t: t eq 'servicePrincipal')&`$top=999"))
    Save $signIns 'servicePrincipalSignIns'
    $audits = @(Get-GraphEvidence ("https://graph.microsoft.com/v1.0/auditLogs/directoryAudits?`$filter=activityDateTime ge $since and targetResources/any(t: t/id eq '$($sp.Id)')&`$top=999"))
    Save $audits 'directoryAuditsForServicePrincipal'
}
if ($app) {
    $appCredentials = Get-MgApplication -ApplicationId $app.Id -Property Id,PasswordCredentials,KeyCredentials
    Save $appCredentials 'applicationCredentials'
    $federatedCredentials = @(Get-MgApplicationFederatedIdentityCredential -ApplicationId $app.Id -All)
    Save $federatedCredentials 'federatedIdentityCredentials'
    $appCredentials.PasswordCredentials | Select-Object KeyId, DisplayName, StartDateTime, EndDateTime, Hint | Format-Table | Out-String | Write-Host
}
""");

        if (upn.Length > 0)
            sb.AppendLine("""

# ---------------- User evidence ----------------
Step "Preserving evidence for user $UserPrincipalName"
$user = Get-MgUser -UserId $UserPrincipalName -Property Id,UserPrincipalName,AccountEnabled,LastPasswordChangeDateTime
Save $user 'user'
Save @(Get-MgUserAuthenticationMethod -UserId $user.Id -All) 'userAuthenticationMethods'
$userSignIns = @(Get-GraphEvidence ("https://graph.microsoft.com/v1.0/auditLogs/signIns?`$filter=createdDateTime ge $since and userId eq '$($user.Id)'&`$top=999"))
Save $userSignIns 'userSignIns'
""");

        if (appId.Length > 0)
            sb.AppendLine("""

# ---------------- Application / service principal containment ----------------
Step "Containing app $AppId (do NOT delete - evidence must be preserved)"
if ($sp) {
    Act "Disable service principal $($sp.DisplayName)" { Update-MgServicePrincipal -ServicePrincipalId $sp.Id -AccountEnabled:$false }
    foreach ($c in $spCredentials.PasswordCredentials) { Act "Remove SP secret $($c.KeyId) ($($c.DisplayName))" { Remove-MgServicePrincipalPassword -ServicePrincipalId $sp.Id -KeyId $c.KeyId } }
    if ($spCredentials.KeyCredentials.Count -gt 0) {
        Act "Remove $($spCredentials.KeyCredentials.Count) service principal certificate credential(s)" {
            Invoke-MgGraphRequest -Method PATCH -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/$($sp.Id)" -ContentType 'application/json' -Body '{"keyCredentials":[]}' | Out-Null
        }
    }
}
if ($app) {
    foreach ($c in $appCredentials.PasswordCredentials) { Act "Remove app secret $($c.KeyId) ($($c.DisplayName))" { Remove-MgApplicationPassword -ApplicationId $app.Id -KeyId $c.KeyId } }
    if ($appCredentials.KeyCredentials.Count -gt 0) {
        Act "Remove $($appCredentials.KeyCredentials.Count) application certificate credential(s)" {
            Invoke-MgGraphRequest -Method PATCH -Uri "https://graph.microsoft.com/v1.0/applications/$($app.Id)" -ContentType 'application/json' -Body '{"keyCredentials":[]}' | Out-Null
        }
    }
    foreach ($f in $federatedCredentials) {
        Act "Remove federated credential $($f.Name) ($($f.Issuer))" { Remove-MgApplicationFederatedIdentityCredential -ApplicationId $app.Id -FederatedIdentityCredentialId $f.Id }
    }
} else {
    Write-Warning "Application object is owned by another tenant (multi-tenant/vendor app). Disable the service principal and contact the vendor for credential rotation."
}
Write-Host "    Next: rotate every secret in Key Vaults this identity could read; review evidence in $EvidencePath." -ForegroundColor Green
""");

        if (upn.Length > 0)
            sb.AppendLine("""

# ---------------- User containment ----------------
Step "Containing user $UserPrincipalName"
Act "Revoke all refresh tokens / sessions" { Revoke-MgUserSignInSession -UserId $user.Id | Out-Null }
if ($DisableUser) { Act "Disable account" { Update-MgUser -UserId $user.Id -AccountEnabled:$false } }
Write-Host "    Next: reset password, review/remove unknown MFA methods, revoke Azure DevOps PATs and SSH keys." -ForegroundColor Green
""");

        if (cidrs.Count > 0)
            sb.AppendLine("""

# ---------------- Conditional Access IP block (report-only) ----------------
Step "Creating named location and report-only block policies for exact attacker IPs"
$ranges = @($BlockCidrs | ForEach-Object { @{ '@odata.type' = '#microsoft.graph.iPv4CidrRange'; cidrAddress = $_ } })
foreach ($r in $ranges) { if ($r.cidrAddress -like '*:*') { $r['@odata.type'] = '#microsoft.graph.iPv6CidrRange' } }
$locationBody = @{ '@odata.type' = '#microsoft.graph.ipNamedLocation'; displayName = 'SecKey - AI agent attacker IPs'; isTrusted = $false; ipRanges = $ranges }
Act "Create named location with $($BlockCidrs.Count) range(s)" {
    $script:loc = New-MgIdentityConditionalAccessNamedLocation -BodyParameter $locationBody
    $userPolicy = @{
        displayName = 'SecKey - Block AI agent attacker IPs (users)'; state = 'enabledForReportingButNotEnforced'
        conditions = @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @('All') }; locations = @{ includeLocations = @($script:loc.Id) } }
        grantControls = @{ operator = 'OR'; builtInControls = @('block') }
    }
    New-MgIdentityConditionalAccessPolicy -BodyParameter $userPolicy | Out-Null
    $wiPolicy = @{
        displayName = 'SecKey - Block AI agent attacker IPs (workload identities)'; state = 'enabledForReportingButNotEnforced'
        conditions = @{ clientApplications = @{ includeServicePrincipals = @('ServicePrincipalsInMyTenant') }; applications = @{ includeApplications = @('All') }; locations = @{ includeLocations = @($script:loc.Id) } }
        grantControls = @{ operator = 'OR'; builtInControls = @('block') }
    }
    try { New-MgIdentityConditionalAccessPolicy -BodyParameter $wiPolicy | Out-Null }
    catch { Write-Warning "Workload identity policy not created (requires Workload ID Premium): $($_.Exception.Message)" }
}
Write-Host "    Policies are REPORT-ONLY. Exclude break-glass accounts, review impact, then switch to On." -ForegroundColor Green
Write-Host "    IP blocks alone will not stop ARTEX (it rotated to 50+ IPs in 10 minutes) - keep behaviour detections enabled." -ForegroundColor Green
""");

        sb.AppendLine("""

Step "Done. Evidence: $EvidencePath"
if (-not $Execute) { Write-Host "Dry run only. Re-run with -Execute after approval." -ForegroundColor Magenta }
""");
        return sb.ToString();
    }
}
