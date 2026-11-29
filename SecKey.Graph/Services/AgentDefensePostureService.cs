using System.Text.Json.Nodes;
using SecKey.Core;

namespace SecKey.Graph.Services;

public enum PostureStatus { Pass, Warn, Fail, NotEvaluated, Manual }

public sealed record PostureFinding(
    string Area, string Control, PostureStatus Status, string Detail, string Recommendation, string DocUrl);

/// <summary>
/// Read-only Entra ID / Intune / privileged-access posture checks mapped to the ARTEX mitigations.
/// Every check is independent: a 401/403 marks that control NotEvaluated instead of failing the run.
/// </summary>
public sealed class AgentDefensePostureService
{
    private const string Learn = "https://learn.microsoft.com/";
    private const string GlobalAdminRoleId = "62e90394-69f5-4237-9190-012177145e10";
    private const string PhishingResistantStrengthId = "00000000-0000-0000-0000-000000000004";
    private const int MaxApplicationsScanned = 5000;

    private static readonly HashSet<string> PrivilegedRoleTemplateIds = new(StringComparer.OrdinalIgnoreCase)
    {
        GlobalAdminRoleId,
        "e8611ab8-c189-46e8-94e1-60213ab1f814", // Privileged Role Administrator
        "7be44c8a-adaf-4e2a-84d6-ab2649e08a13", // Privileged Authentication Administrator
        "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3", // Application Administrator
        "158c047a-c907-4556-b7ef-446551a6b5f7", // Cloud Application Administrator
        "194ae4cb-b126-40b2-bd5b-6091b380977d", // Security Administrator
        "29232cdf-9323-42fd-ade2-1d097af3e4de", // Exchange Administrator
        "f28a1f50-f6e7-4571-818b-6a12f2af6b6c", // SharePoint Administrator
        "3a2c62db-5318-420d-8d74-23affee5d9d5", // Intune Administrator
        "fe930be7-5e62-47db-91af-98c3a49a38b1", // User Administrator
        "b0f54661-2d74-4c50-afa3-1ec803f12efe", // Billing Administrator
        "c4e39bd9-1100-46d3-8c65-fb160da0071f", // Authentication Administrator
        "729827e3-9c14-49f7-bb1b-9608f156bbb8", // Helpdesk Administrator
        "966707d0-3269-4727-9be2-8c3a10f19b9d", // Password Administrator
        "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9", // Conditional Access Administrator
    };

    private readonly GraphHttpClient _graph;
    private readonly TimeProvider _time;

    public AgentDefensePostureService(GraphHttpClient graph, TimeProvider? time = null)
    {
        _graph = graph;
        _time = time ?? TimeProvider.System;
    }

    public async Task<IReadOnlyList<PostureFinding>> RunAsync(IProgress<string>? progress = null, CancellationToken ct = default)
    {
        var findings = new List<PostureFinding>();

        progress?.Report("Reading Conditional Access policies...");
        await Guard(findings, "Conditional Access", "Conditional Access policies",
            Learn + "entra/identity/conditional-access/policy-all-users-mfa-strength",
            async () => findings.AddRange(EvaluateConditionalAccess(await ListAsync("identity/conditionalAccess/policies", ct))));

        progress?.Report("Reading security defaults and authorization policy...");
        await Guard(findings, "Entra ID", "Security defaults", Learn + "entra/fundamentals/configure-security", async () =>
        {
            var node = await _graph.GetAsync("policies/identitySecurityDefaultsEnforcementPolicy", beta: false, ct);
            var enabled = node?["isEnabled"]?.GetValue<bool>() ?? false;
            findings.Add(new("Entra ID", "Security defaults", PostureStatus.Manual,
                enabled ? "Security defaults are ON." : "Security defaults are OFF.",
                enabled ? "Fine for small tenants; move to Conditional Access for granular admin and workload-identity controls."
                        : "Ensure equivalent Conditional Access policies exist (checked above).",
                Learn + "entra/fundamentals/configure-security"));
        });

        await Guard(findings, "Entra ID", "Authorization policy", Learn + "entra/identity/enterprise-apps/configure-user-consent", async () =>
        {
            var node = await _graph.GetAsync("policies/authorizationPolicy", beta: false, ct);
            findings.AddRange(EvaluateAuthorizationPolicy(node));
        });

        progress?.Report("Reading privileged role assignments...");
        await Guard(findings, "Privileged access", "Directory role assignments",
            Learn + "entra/identity/role-based-access-control/best-practices", async () =>
            {
                var assignments = await ListAsync("roleManagement/directory/roleAssignments?$expand=principal", ct, beta: false);
                findings.AddRange(EvaluateRoleAssignments(assignments));
            });

        progress?.Report("Reading app registrations...");
        await Guard(findings, "Workload identities", "Application credentials",
            Learn + "entra/identity/enterprise-apps/tutorial-enforce-secret-standards", async () =>
            {
                var apps = await ListAsync("applications?$select=id,appId,displayName,passwordCredentials,keyCredentials&$top=999", ct,
                    beta: false, limit: MaxApplicationsScanned);
                findings.AddRange(EvaluateApplicationCredentials(apps, _time.GetUtcNow()));
            });

        await Guard(findings, "Workload identities", "Default app management policy",
            Learn + "entra/identity/enterprise-apps/tutorial-enforce-secret-standards", async () =>
            {
                var node = await _graph.GetAsync("policies/defaultAppManagementPolicy", beta: false, ct);
                var enabled = node?["isEnabled"]?.GetValue<bool>() ?? false;
                var restrictions = node?["applicationRestrictions"]?["passwordCredentials"] as JsonArray;
                var hasRestrictions = restrictions is { Count: > 0 };
                findings.Add(new("Workload identities", "Default app management policy",
                    enabled && hasRestrictions ? PostureStatus.Pass : PostureStatus.Warn,
                    enabled ? $"Enabled with {restrictions?.Count ?? 0} password-credential restriction(s)." : "Not enabled.",
                    "Enforce app management policy: block password secrets or cap lifetime (e.g. 180 days) so stolen secrets expire.",
                    Learn + "entra/identity/enterprise-apps/tutorial-enforce-secret-standards"));
            });

        await Guard(findings, "Workload identities", "Microsoft Graph application permissions",
            Learn + "security/operations/incident-response-playbook-compromised-malicious-app", async () =>
            {
                progress?.Report("Reading Microsoft Graph application permission grants...");
                var graphSp = await _graph.GetAsync(
                    "servicePrincipals(appId='00000003-0000-0000-c000-000000000000')?$select=id,appRoles", beta: false, ct)
                    ?? throw new SecKeyException("Microsoft Graph service principal not found.");
                var graphSpId = Str(graphSp["id"]);
                if (!Guid.TryParse(graphSpId, out _)) throw new SecKeyException("Unexpected Microsoft Graph service principal id.");
                var assignments = (await ListAsync($"servicePrincipals/{graphSpId}/appRoleAssignedTo?$top=999", ct, beta: false, limit: 20_000))
                    .Where(a => Str(a["principalType"]) == "ServicePrincipal").ToList();

                var dangerousRoleIds = (graphSp["appRoles"] as JsonArray ?? [])
                    .Where(r => DangerousGraphAppRoles.Contains(Str(r?["value"]))).Select(r => Str(r?["id"])).ToHashSet(StringComparer.OrdinalIgnoreCase);
                var owners = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
                foreach (var pid in assignments.Where(a => dangerousRoleIds.Contains(Str(a["appRoleId"])))
                             .Select(a => Str(a["principalId"])).Distinct().Where(p => Guid.TryParse(p, out _)).Take(200))
                {
                    var sp = await _graph.GetAsync($"servicePrincipals/{pid}?$select=id,appOwnerOrganizationId", beta: false, ct);
                    owners[pid] = sp?["appOwnerOrganizationId"]?.ToString();
                }
                var org = await ListAsync("organization?$select=id", ct, beta: false, limit: 1);
                var tenantId = org.Count > 0 ? Str(org[0]["id"]) : null;
                findings.AddRange(EvaluateGraphAppRoleGrants(graphSp, assignments, owners, tenantId));
            });

        progress?.Report("Reading password protection settings...");
        await Guard(findings, "Entra ID", "Password protection & smart lockout",
            Learn + "entra/identity/authentication/concept-password-ban-bad", async () =>
            {
                var settings = await ListAsync("groupSettings", ct, beta: false);
                findings.Add(EvaluatePasswordSettings(settings));
            });

        progress?.Report("Reading Intune compliance and endpoint security...");
        await Guard(findings, "Intune", "Device compliance policies",
            Learn + "intune/intune-service/protect/device-compliance-get-started", async () =>
            {
                var policies = await ListAsync("deviceManagement/deviceCompliancePolicies?$select=id,displayName", ct, beta: false);
                findings.Add(new("Intune", "Device compliance policies",
                    policies.Count > 0 ? PostureStatus.Pass : PostureStatus.Fail,
                    $"{policies.Count} compliance policy(ies).",
                    "Compliance must exist for Conditional Access 'require compliant device' to protect admin sign-ins.",
                    Learn + "intune/intune-service/protect/device-compliance-get-started"));
            });

        await Guard(findings, "Intune", "Endpoint security (LAPS / ASR / EDR)",
            Learn + "intune/intune-service/protect/security-baselines", async () =>
            {
                var policies = await ListAsync(
                    "deviceManagement/configurationPolicies?$select=id,name,templateReference&$top=100", ct, beta: true);
                findings.AddRange(EvaluateEndpointSecurity(policies));
            });

        findings.Add(new("Logging", "Entra diagnostic settings & Graph activity logs", PostureStatus.Manual,
            "Diagnostic settings are an Azure Monitor resource and cannot be read with delegated Graph scopes.",
            "Stream SigninLogs, AuditLogs, AADServicePrincipalSignInLogs and MicrosoftGraphActivityLogs to Sentinel so the hunting queries work.",
            Learn + "entra/identity/monitoring-health/howto-configure-diagnostic-settings"));
        findings.Add(new("Defender", "Automatic attack disruption", PostureStatus.Manual,
            "Requires Defender XDR portal review.",
            "Confirm automatic attack disruption is enabled and Defender for Identity sensors cover all DCs.",
            Learn + "defender-xdr/automatic-attack-disruption"));
        findings.Add(new("Secrets", "Source-code secret scanning & push protection", PostureStatus.Manual,
            "GitHub / Azure DevOps settings are outside Microsoft Graph.",
            "Enable secret scanning with push protection on every org/repo; ARTEX went from a leaked GitHub secret to Key Vault exfiltration in ~5 minutes. Use the Exposure Scanner tab for local folders.",
            Learn + "azure/devops/repos/security/github-advanced-security-secret-scanning"));
        findings.Add(new("Defender", "Defender for Cloud plans (Key Vault, Storage, ARM, App Service, AI)", PostureStatus.Manual,
            "Azure subscription settings are outside Microsoft Graph.",
            "Enable Defender for Key Vault, Resource Manager, Storage, App Service and AI threat protection on every subscription.",
            Learn + "azure/defender-for-cloud/ai-onboarding"));
        findings.Add(new("Response", "Pre-approved containment runbook", PostureStatus.Manual,
            "Agent attacks move faster than approval chains (privilege to cloud in under 3 hours).",
            "Pre-approve disabling service principals, removing credentials and revoking sessions; generate the script on the Containment tab.",
            Learn + "security/operations/incident-response-playbook-compromised-malicious-app"));

        progress?.Report($"Posture check complete: {findings.Count} findings.");
        return findings;
    }

    private async Task Guard(List<PostureFinding> findings, string area, string control, string doc, Func<Task> check)
    {
        try { await check(); }
        catch (SecKeyException ex) when (ex.StatusCode is 401 or 403)
        {
            findings.Add(new(area, control, PostureStatus.NotEvaluated,
                "Signed-in account lacks permission for this read (HTTP " + ex.StatusCode + ").",
                "Sign in with a Security Reader / Global Reader account and consent Policy.Read.All and RoleManagement.Read.Directory.", doc));
        }
        catch (SecKeyException ex)
        {
            findings.Add(new(area, control, PostureStatus.NotEvaluated,
                "Graph request failed" + (ex.StatusCode is { } code ? $" (HTTP {code})." : "."),
                "Retry later or verify licensing (some controls require Entra ID P1/P2 or Intune).", doc));
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or System.Text.Json.JsonException)
        {
            findings.Add(new(area, control, PostureStatus.NotEvaluated, "Request failed: " + ex.GetType().Name,
                "Check network connectivity and retry.", doc));
        }
    }

    private async Task<List<JsonNode>> ListAsync(string relative, CancellationToken ct, bool beta = false, int limit = 10_000)
    {
        var list = new List<JsonNode>();
        await foreach (var item in _graph.PagedAsync(relative, beta, ct))
        {
            list.Add(item);
            if (list.Count >= limit) break;
        }
        return list;
    }

    internal static IEnumerable<PostureFinding> EvaluateConditionalAccess(IReadOnlyList<JsonNode> policies)
    {
        var enabled = policies.Where(p => string.Equals(Str(p["state"]), "enabled", StringComparison.OrdinalIgnoreCase)).ToList();
        var reportOnly = policies.Count(p => string.Equals(Str(p["state"]), "enabledForReportingButNotEnforced", StringComparison.OrdinalIgnoreCase));

        bool AllUsers(JsonNode p) => Values(p["conditions"]?["users"]?["includeUsers"]).Contains("All", StringComparer.OrdinalIgnoreCase);
        bool AllApps(JsonNode p) => Values(p["conditions"]?["applications"]?["includeApplications"]).Contains("All", StringComparer.OrdinalIgnoreCase);
        bool Grants(JsonNode p, string control) => Values(p["grantControls"]?["builtInControls"]).Contains(control, StringComparer.OrdinalIgnoreCase);
        bool RequiresMfa(JsonNode p) => Grants(p, "mfa") || p["grantControls"]?["authenticationStrength"] is not null;
        bool TargetsAdminRoles(JsonNode p) => Values(p["conditions"]?["users"]?["includeRoles"]).Any(PrivilegedRoleTemplateIds.Contains);

        var mfaAll = enabled.Any(p => AllUsers(p) && AllApps(p) && RequiresMfa(p));
        yield return new("Conditional Access", "MFA for all users", mfaAll ? PostureStatus.Pass : PostureStatus.Fail,
            mfaAll ? "An enabled policy requires MFA for all users and all resources." : "No enabled all-users/all-resources MFA policy found.",
            "ARTEX sprays passwords at machine speed. Require MFA for every user (exclude only break-glass accounts).",
            Learn + "entra/identity/conditional-access/policy-all-users-mfa-strength");

        var phishAdmin = enabled.Any(p => (TargetsAdminRoles(p) || AllUsers(p)) &&
            string.Equals(Str(p["grantControls"]?["authenticationStrength"]?["id"]), PhishingResistantStrengthId, StringComparison.OrdinalIgnoreCase));
        yield return new("Conditional Access", "Phishing-resistant MFA for admins", phishAdmin ? PostureStatus.Pass : PostureStatus.Fail,
            phishAdmin ? "Admin roles require the phishing-resistant authentication strength." : "No policy enforces phishing-resistant strength for admin roles.",
            "Require passkeys / FIDO2 / Windows Hello for Business for privileged roles so harvested OTPs cannot be replayed.",
            Learn + "entra/identity/conditional-access/policy-admin-phish-resistant-mfa");

        var legacy = enabled.Any(p => Grants(p, "block") &&
            Values(p["conditions"]?["clientAppTypes"]).Any(v => v.Equals("exchangeActiveSync", StringComparison.OrdinalIgnoreCase) || v.Equals("other", StringComparison.OrdinalIgnoreCase)));
        yield return new("Conditional Access", "Block legacy authentication", legacy ? PostureStatus.Pass : PostureStatus.Fail,
            legacy ? "Legacy authentication is blocked." : "No enabled policy blocks legacy authentication client types.",
            "Legacy protocols bypass MFA and are the first target of automated spraying.",
            Learn + "entra/identity/conditional-access/policy-block-legacy-authentication");

        var signInRisk = enabled.Any(p => Values(p["conditions"]?["signInRiskLevels"]).Any());
        var userRisk = enabled.Any(p => Values(p["conditions"]?["userRiskLevels"]).Any());
        yield return new("Conditional Access", "Sign-in and user risk policies",
            signInRisk && userRisk ? PostureStatus.Pass : signInRisk || userRisk ? PostureStatus.Warn : PostureStatus.Fail,
            $"Sign-in risk policy: {(signInRisk ? "yes" : "no")}; user risk policy: {(userRisk ? "yes" : "no")}.",
            "Use ID Protection risk to force MFA / secure password change when spray or leaked-credential detections fire (Entra ID P2).",
            Learn + "entra/id-protection/howto-identity-protection-configure-risk-policies");

        var workload = enabled.Any(p => p["conditions"]?["clientApplications"]?["includeServicePrincipals"] is JsonArray { Count: > 0 });
        yield return new("Conditional Access", "Workload identity Conditional Access", workload ? PostureStatus.Pass : PostureStatus.Warn,
            workload ? "At least one policy targets service principals." : "No policy targets workload identities.",
            "Restrict single-tenant service principals to trusted locations so stolen client secrets fail elsewhere (Workload Identities Premium).",
            Learn + "entra/identity/conditional-access/workload-identity");

        var compliantAdmin = enabled.Any(p => TargetsAdminRoles(p) && (Grants(p, "compliantDevice") || Grants(p, "domainJoinedDevice")));
        yield return new("Conditional Access", "Compliant device for admins", compliantAdmin ? PostureStatus.Pass : PostureStatus.Warn,
            compliantAdmin ? "Admin roles require a compliant or hybrid-joined device." : "Admin roles are not bound to managed devices.",
            "Require privileged sessions from compliant (ideally PAW) devices.",
            Learn + "security/privileged-access-workstations/privileged-access-devices");

        if (reportOnly > 0)
            yield return new("Conditional Access", "Report-only policies", PostureStatus.Warn,
                $"{reportOnly} policy(ies) are report-only and do not enforce.",
                "Review sign-in impact and switch to On once validated.",
                Learn + "entra/identity/conditional-access/policy-all-users-mfa-strength");
    }

    internal static IEnumerable<PostureFinding> EvaluateAuthorizationPolicy(JsonNode? node)
    {
        var perms = node?["defaultUserRolePermissions"];
        var createApps = perms?["allowedToCreateApps"]?.GetValue<bool>() ?? true;
        yield return new("Entra ID", "Users can register applications", createApps ? PostureStatus.Fail : PostureStatus.Pass,
            createApps ? "Any user can create app registrations." : "App registration restricted to admins/app developers.",
            "Set 'Users can register applications' to No so a compromised user cannot mint new app credentials.",
            Learn + "entra/identity/role-based-access-control/delegate-app-roles");

        var grants = Values(perms?["permissionGrantPoliciesAssigned"]).ToList();
        var legacyAll = grants.Any(g => g.Contains("microsoft-user-default-legacy", StringComparison.OrdinalIgnoreCase));
        var low = grants.Any(g => g.Contains("microsoft-user-default-low", StringComparison.OrdinalIgnoreCase));
        yield return new("Entra ID", "User consent to apps",
            legacyAll ? PostureStatus.Fail : low ? PostureStatus.Warn : PostureStatus.Pass,
            legacyAll ? "Users can consent to any app." : low ? "Users can consent to low-impact permissions from verified publishers." : "User consent disabled.",
            "Disable user consent or limit it to verified publishers; enable the admin consent workflow.",
            Learn + "entra/identity/enterprise-apps/configure-user-consent");
    }

    internal static IEnumerable<PostureFinding> EvaluateRoleAssignments(IReadOnlyList<JsonNode> assignments)
    {
        var globalAdmins = assignments
            .Where(a => string.Equals(Str(a["roleDefinitionId"]), GlobalAdminRoleId, StringComparison.OrdinalIgnoreCase))
            .Select(a => Str(a["principalId"])).Distinct(StringComparer.OrdinalIgnoreCase).Count();
        yield return new("Privileged access", "Global Administrator count",
            globalAdmins is >= 2 and <= 4 ? PostureStatus.Pass : globalAdmins < 2 ? PostureStatus.Warn : PostureStatus.Fail,
            $"{globalAdmins} active Global Administrator assignment(s) (eligible PIM assignments not counted).",
            "Keep fewer than five Global Administrators, use PIM for just-in-time elevation, and keep two monitored break-glass accounts.",
            Learn + "entra/identity/role-based-access-control/best-practices");

        var privilegedSps = assignments
            .Where(a => PrivilegedRoleTemplateIds.Contains(Str(a["roleDefinitionId"])) &&
                        Str(a["principal"]?["@odata.type"]).EndsWith("servicePrincipal", StringComparison.OrdinalIgnoreCase))
            .Select(a => Str(a["principal"]?["displayName"]))
            .Where(n => n.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(n => n).ToList();
        yield return new("Privileged access", "Service principals in privileged roles",
            privilegedSps.Count == 0 ? PostureStatus.Pass : PostureStatus.Warn,
            privilegedSps.Count == 0 ? "No service principals hold privileged directory roles."
                : $"{privilegedSps.Count}: {string.Join(", ", privilegedSps.Take(10))}{(privilegedSps.Count > 10 ? ", ..." : "")}",
            "ARTEX chains stolen app secrets into role abuse. Prefer managed identities, scope Graph app permissions, and monitor these apps.",
            Learn + "entra/architecture/security-operations-applications");
    }

    internal static IEnumerable<PostureFinding> EvaluateApplicationCredentials(IReadOnlyList<JsonNode> apps, DateTimeOffset now)
    {
        int withSecrets = 0, longLived = 0, expired = 0;
        var longLivedNames = new List<string>();
        var recentNames = new List<string>();
        int recent = 0;
        foreach (var app in apps)
        {
            foreach (var credKind in new[] { "passwordCredentials", "keyCredentials" })
            {
                if (app[credKind] is not JsonArray creds) continue;
                foreach (var c in creds)
                {
                    if (Date(c?["startDateTime"]) is { } added && added <= now && (now - added).TotalDays <= 14)
                    {
                        recent++;
                        if (recentNames.Count < 10) recentNames.Add(Str(app["displayName"]));
                    }
                }
            }
            if (app["passwordCredentials"] is not JsonArray secrets || secrets.Count == 0) continue;
            withSecrets++;
            foreach (var s in secrets)
            {
                var start = Date(s?["startDateTime"]);
                var end = Date(s?["endDateTime"]);
                if (end is { } e && e < now) expired++;
                if (start is { } st && end is { } en && (en - st).TotalDays > 180 && en > now)
                {
                    longLived++;
                    if (longLivedNames.Count < 10) longLivedNames.Add(Str(app["displayName"]));
                }
            }
        }

        yield return new("Workload identities", "Apps using client secrets", withSecrets == 0 ? PostureStatus.Pass : PostureStatus.Warn,
            $"{withSecrets} of {apps.Count} app registration(s) use password secrets{(apps.Count >= MaxApplicationsScanned ? " (scan capped)" : "")}.",
            "Prefer managed identities, federated credentials or certificates in Key Vault over client secrets.",
            Learn + "entra/identity/enterprise-apps/tutorial-enforce-secret-standards");
        yield return new("Workload identities", "Long-lived client secrets (>180 days)", longLived == 0 ? PostureStatus.Pass : PostureStatus.Fail,
            longLived == 0 ? "None found." : $"{longLived} secret(s); e.g. {string.Join(", ", longLivedNames.Distinct())}",
            "Rotate and shorten secret lifetimes; enforce maximum lifetime with app management policy.",
            Learn + "entra/identity/enterprise-apps/tutorial-enforce-secret-standards");
        yield return new("Workload identities", "Expired client secrets", expired == 0 ? PostureStatus.Pass : PostureStatus.Warn,
            $"{expired} expired secret(s) still present.",
            "Remove expired credentials; sign-in errors 7000215/7000222 from unknown IPs indicate someone is trying old secrets.",
            Learn + "entra/architecture/security-operations-applications");
        yield return new("Workload identities", "Credentials added in the last 14 days", recent == 0 ? PostureStatus.Pass : PostureStatus.Warn,
            recent == 0 ? "None found." : $"{recent} new secret/certificate(s); e.g. {string.Join(", ", recentNames.Distinct())}",
            "Confirm each new credential was an approved change - ARTEX adds credentials to existing apps for persistence.",
            Learn + "security/operations/incident-response-playbook-compromised-malicious-app");
    }

    internal static readonly HashSet<string> DangerousGraphAppRoles = new(StringComparer.OrdinalIgnoreCase)
    {
        "RoleManagement.ReadWrite.Directory", "AppRoleAssignment.ReadWrite.All", "Application.ReadWrite.All",
        "Directory.ReadWrite.All", "Mail.Read", "Mail.ReadWrite", "Mail.Send", "Files.ReadWrite.All", "Files.Read.All",
        "Sites.Read.All", "Sites.ReadWrite.All", "Sites.FullControl.All", "User.ReadWrite.All", "Group.ReadWrite.All",
        "Policy.ReadWrite.ConditionalAccess", "DeviceManagementConfiguration.ReadWrite.All", "DeviceManagementManagedDevices.PrivilegedOperations.All",
    };

    /// <summary>
    /// Flags service principals holding high-impact Microsoft Graph application permissions, separating multi-tenant
    /// (vendor-owned) apps - the Storm-0940 supply-chain vector - from first-party apps.
    /// </summary>
    internal static IEnumerable<PostureFinding> EvaluateGraphAppRoleGrants(
        JsonNode graphServicePrincipal, IReadOnlyList<JsonNode> assignments, IReadOnlyDictionary<string, string?> ownerTenantByPrincipal, string? tenantId)
    {
        var roleNames = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (graphServicePrincipal["appRoles"] is JsonArray roles)
            foreach (var r in roles)
                if (Str(r?["id"]) is { Length: > 0 } id) roleNames[id] = Str(r?["value"]);

        var byPrincipal = new Dictionary<string, (string Name, HashSet<string> Roles)>(StringComparer.OrdinalIgnoreCase);
        foreach (var a in assignments)
        {
            if (!roleNames.TryGetValue(Str(a["appRoleId"]), out var role) || !DangerousGraphAppRoles.Contains(role)) continue;
            var pid = Str(a["principalId"]);
            if (!byPrincipal.TryGetValue(pid, out var entry))
                byPrincipal[pid] = entry = (Str(a["principalDisplayName"]), new HashSet<string>(StringComparer.OrdinalIgnoreCase));
            entry.Roles.Add(role);
        }

        var external = byPrincipal.Where(p => ownerTenantByPrincipal.TryGetValue(p.Key, out var owner)
            && !string.IsNullOrEmpty(owner) && !string.Equals(owner, tenantId, StringComparison.OrdinalIgnoreCase)).ToList();
        var internalApps = byPrincipal.Except(external).ToList();

        static string Describe(IEnumerable<KeyValuePair<string, (string Name, HashSet<string> Roles)>> items) =>
            string.Join("; ", items.Take(8).Select(p => $"{p.Value.Name} [{string.Join(", ", p.Value.Roles.Take(4))}]"));

        yield return new("Workload identities", "Third-party apps with high-impact Graph permissions",
            external.Count == 0 ? PostureStatus.Pass : PostureStatus.Fail,
            external.Count == 0 ? "None found." : $"{external.Count} vendor app(s): {Describe(external)}",
            "Review each multi-tenant vendor app; remove unused grants, restrict with CA for workload identities, and monitor its sign-ins (Storm-0940 abused a vendor app).",
            Learn + "security/operations/incident-response-playbook-compromised-malicious-app");
        yield return new("Workload identities", "Tenant apps with high-impact Graph permissions",
            internalApps.Count == 0 ? PostureStatus.Pass : PostureStatus.Warn,
            internalApps.Count == 0 ? "None found." : $"{internalApps.Count} app(s): {Describe(internalApps)}",
            "Scope permissions down (e.g. Sites.Selected, RBAC for applications) and move these apps to managed identities or certificates.",
            Learn + "entra/identity/enterprise-apps/migrate-applications-from-secrets");
    }

    internal static PostureFinding EvaluatePasswordSettings(IReadOnlyList<JsonNode> settings)
    {
        var pw = settings.FirstOrDefault(s => string.Equals(Str(s["displayName"]), "Password Rule Settings", StringComparison.OrdinalIgnoreCase));
        if (pw is null)
            return new("Entra ID", "Password protection & smart lockout", PostureStatus.Warn,
                "Tenant uses default password protection settings (global banned list + default smart lockout).",
                "Add a custom banned-password list (company/product names) and tune lockout threshold/duration.",
                Learn + "entra/identity/authentication/concept-password-ban-bad");

        var values = (pw["values"] as JsonArray ?? []).Where(v => v is not null)
            .ToDictionary(v => Str(v!["name"]), v => Str(v!["value"]), StringComparer.OrdinalIgnoreCase);
        var customOn = values.TryGetValue("EnableBannedPasswordCheck", out var c) && c.Equals("True", StringComparison.OrdinalIgnoreCase);
        var hasList = values.TryGetValue("BannedPasswordList", out var list) && !string.IsNullOrWhiteSpace(list);
        values.TryGetValue("LockoutThreshold", out var threshold);
        values.TryGetValue("LockoutDurationInSeconds", out var duration);
        var ok = customOn && hasList;
        return new("Entra ID", "Password protection & smart lockout", ok ? PostureStatus.Pass : PostureStatus.Warn,
            $"Custom banned list: {(ok ? "enforced" : "not enforced")}; lockout threshold {Fallback(threshold, "10")}, duration {Fallback(duration, "60")}s.",
            "Enforce a custom banned-password list; keep lockout threshold at 10 or lower.",
            Learn + "entra/identity/authentication/howto-password-smart-lockout");
    }

    internal static IEnumerable<PostureFinding> EvaluateEndpointSecurity(IReadOnlyList<JsonNode> policies)
    {
        string Family(JsonNode p) => (Str(p["templateReference"]?["templateFamily"]) + " " + Str(p["templateReference"]?["templateDisplayName"]) + " " + Str(p["name"])).ToLowerInvariant();
        var families = policies.Select(Family).ToList();

        (string Control, string[] Keys, string Rec, string Doc)[] checks =
        [
            ("Windows LAPS policy", ["laps", "local admin password"], "Deploy Windows LAPS so a compromised local admin cannot be reused across devices.", Learn + "intune/intune-service/protect/windows-laps-policy"),
            ("Attack surface reduction rules", ["attacksurfacereduction", "attack surface reduction"], "Deploy ASR rules (block credential stealing from LSASS, Office child processes, obfuscated scripts).", Learn + "intune/intune-service/protect/endpoint-security-asr-policy"),
            ("EDR onboarding", ["endpointdetectionreponse", "endpointdetectionresponse", "endpoint detection and response", "edr"], "Onboard all devices to Defender for Endpoint via EDR policy.", Learn + "intune/intune-service/protect/endpoint-security-edr-policy"),
            ("Security baseline", ["baseline"], "Assign the Windows / Defender security baselines.", Learn + "intune/intune-service/protect/security-baselines"),
            ("App Control for Business", ["application control", "app control", "applicationcontrol"], "Use App Control to block unapproved tooling dropped by intruders.", Learn + "intune/intune-service/protect/endpoint-security-app-control-policy"),
            ("Endpoint Privilege Management", ["endpointprivilegemanagement", "elevation"], "Use EPM to remove standing local admin rights.", Learn + "intune/intune-service/protect/epm-overview"),
        ];
        foreach (var (control, keys, rec, doc) in checks)
        {
            var count = families.Count(f => keys.Any(k => f.Contains(k, StringComparison.Ordinal)));
            yield return new("Intune", control, count > 0 ? PostureStatus.Pass : PostureStatus.Warn,
                count > 0 ? $"{count} matching settings-catalog / endpoint security policy(ies)." : "No matching policy found (first 100 settings-catalog policies scanned).",
                rec, doc);
        }
    }

    private static string Str(JsonNode? node)
    {
        if (node is not JsonValue v) return "";
        return v.TryGetValue<string>(out var s) ? s : v.ToJsonString().Trim('"');
    }

    private static IEnumerable<string> Values(JsonNode? node)
        => node is JsonArray arr ? arr.Select(Str).Where(s => s.Length > 0) : [];

    private static DateTimeOffset? Date(JsonNode? node)
        => DateTimeOffset.TryParse(Str(node), System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.AssumeUniversal, out var d) ? d : null;

    private static string Fallback(string? value, string fallback) => string.IsNullOrWhiteSpace(value) ? fallback + " (default)" : value;
}
