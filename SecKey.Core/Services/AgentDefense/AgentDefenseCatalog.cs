namespace SecKey.Core.Services.AgentDefense;

public sealed record HuntingQuery(string Title, string Platform, string Description, string Kql);

public sealed record GuidanceLink(string Area, string Title, string WhyItMatters, string Url);

public sealed record EscalationTier(int Tier, string Name, string ScoreRange, string Action, string Guardrail);

/// <summary>
/// Static knowledge base for the AI agent defense module: ARTEX hunting queries, verified Microsoft Learn guidance,
/// and the agent-traffic disruption guardrails. Links were verified reachable when added.
/// </summary>
public static class AgentDefenseCatalog
{
    private const string Learn = "https://learn.microsoft.com/";

    public static IReadOnlyList<EscalationTier> EscalationLadder { get; } =
    [
        new(0, "Observe", "0-29", "Log only; build a per-session baseline.", "Never act on a single weak signal."),
        new(1, "Friction", "30-44", "JavaScript challenge, step-up interaction, slower pagination.", "Allow-list accessibility tools, RPA and partners first."),
        new(2, "Tarpit", "45-59", "Add latency, shrink page size, cap concurrency per session.", "User agent and client JS are hints only - cannot reach deception on their own."),
        new(3, "Degrade", "60-79", "Strict rate limits, generic errors, strip verbose metadata.", "Escalate, don't block: humans who trip this must still be able to complete the task."),
        new(4, "Deceive", "80-89", "Serve inert decoy content / fake wins to the scored session only.", "Requires a high-confidence trigger (honey path, canary reuse, instruction trap). No real PII in decoys."),
        new(5, "Sinkhole", "90-100", "Route the session to an isolated synthetic backend and alert the SOC.", "Per-service kill switch; log every decoy served for later review."),
    ];

    public static IReadOnlyList<string> Guardrails { get; } =
    [
        "Escalate, don't block - every tier must be reversible and session-scoped.",
        "User-agent strings and client-side JavaScript signals are hints only; they are trivially spoofed (ARTEX defaults to artex-enrich/* and norma/* but operators can change them).",
        "Deception (tiers 4-5) only after a high-confidence trigger: honey path, canary token reuse, or instruction-trap compliance.",
        "Decoys must be inert: no real PII, no working credentials, no executable payloads.",
        "Keep a kill switch per service and log every decoy served (who, when, which decoy).",
        "Allow-list accessibility tools, RPA bots and contracted partners before enabling friction.",
        "Treat anonymizers (Tor, VPN, residential proxies) as a risk signal that raises friction, not a blanket block.",
        "Run a perception loop: red team replays agent behaviour, blue team tunes signals, green team validates no customer impact.",
        "Start WAF policies in Detection/Log mode; move to Prevention only after false-positive review.",
    ];

    public static IReadOnlyList<string> ArtexBehaviours { get; } =
    [
        "Autonomous recon: subdomain/endpoint enumeration, OpenAPI/Swagger, robots.txt, source maps and documentation scraping.",
        "Machine-speed request cadence with very low timing variance and immediate retry after errors.",
        "Fetches HTML without loading CSS/JS/images; missing Sec-Fetch-* headers despite a browser user agent.",
        "Secret hunting: .env, .git/config, appsettings.json, web.config, backup archives, cloud credential files.",
        "Exploit chaining: SQLi/SSTI/path traversal payloads followed by credential reuse against identity endpoints.",
        "Identity abuse: password spray, app secret theft, adding credentials to app registrations, then assigning privileged roles.",
        "Uses discovered secrets for Microsoft Graph and Azure management API calls; tool-call style bursts of read-only enumeration.",
    ];

    public static IReadOnlyList<HuntingQuery> HuntingQueries { get; } =
    [
        new("Password spray burst against Entra ID", "Microsoft Sentinel / Defender XDR",
            "Many distinct accounts failing from one IP in a short window - typical of an agent replaying a credential list.",
            """
SigninLogs
| where TimeGenerated > ago(1d)
| where ResultType in ("50126", "50053", "50055", "50057")
| summarize FailedAccounts = dcount(UserPrincipalName), Attempts = count(),
            FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated),
            Apps = make_set(AppDisplayName, 10), UserAgents = make_set(UserAgent, 5)
          by IPAddress, bin(TimeGenerated, 10m)
| where FailedAccounts >= 15
| order by FailedAccounts desc
"""),
        new("Microsoft Graph calls from agent or automation user agents", "Microsoft Sentinel (MicrosoftGraphActivityLogs)",
            "Graph activity with ARTEX default user agents or scripted HTTP clients. User agent is a hint - correlate with app and IP.",
            """
MicrosoftGraphActivityLogs
| where TimeGenerated > ago(7d)
| extend ua = tolower(UserAgent)
| where ua has_any ("artex-enrich", "norma/", "python-httpx", "python-requests", "go-http-client", "headlesschrome")
| summarize Requests = count(), Endpoints = dcount(RequestUri), SampleUris = make_set(RequestUri, 10),
            Errors = countif(ResponseStatusCode >= 400)
          by AppId, ServicePrincipalId, UserId, IPAddress, UserAgent
| order by Requests desc
"""),
        new("App credential added then privileged role assigned", "Microsoft Sentinel (AuditLogs)",
            "Classic post-compromise chain: attacker adds a secret/certificate to an app, then grants it a directory role.",
            """
let window = 2h;
let credAdds = AuditLogs
| where TimeGenerated > ago(7d)
| where OperationName has_any ("Add service principal credentials", "Update application – Certificates and secrets management")
| extend TargetId = tostring(TargetResources[0].id), Actor = tostring(InitiatedBy.user.userPrincipalName)
| project CredTime = TimeGenerated, TargetId, Actor, CredOp = OperationName;
AuditLogs
| where TimeGenerated > ago(7d)
| where OperationName in ("Add member to role", "Add eligible member to role", "Add app role assignment to service principal")
| extend TargetId = tostring(TargetResources[0].id), Role = tostring(TargetResources[0].modifiedProperties[1].newValue)
| project RoleTime = TimeGenerated, TargetId, Role, RoleOp = OperationName
| join kind=inner credAdds on TargetId
| where RoleTime between (CredTime .. CredTime + window)
| project CredTime, RoleTime, TargetId, Actor, CredOp, RoleOp, Role
"""),
        new("Service principal sign-ins from one IP across many apps", "Microsoft Sentinel (AADServicePrincipalSignInLogs)",
            "An agent testing stolen client secrets: many apps from one IP, including invalid/expired secret errors 7000215/7000222.",
            """
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(1d)
| summarize Apps = dcount(AppId), Attempts = count(),
            BadSecret = countif(ResultType in ("7000215", "7000222")),
            Successes = countif(ResultType == "0"), AppNames = make_set(ServicePrincipalName, 10)
          by IPAddress, bin(TimeGenerated, 30m)
| where Apps >= 3 or BadSecret >= 5
| order by Apps desc, BadSecret desc
"""),
        new("WAF request bursts and honey path hits", "Microsoft Sentinel (AzureDiagnostics / AGWAccessLogs)",
            "Per-client request rate, error ratio and path diversity at Application Gateway. Replace honey paths with your own.",
            """
let honey = dynamic(["/api/v0/internal/", "/debug/export", "/admin-legacy/"]);
AGWAccessLogs
| where TimeGenerated > ago(1d)
| summarize Requests = count(), Paths = dcount(RequestUri),
            Errors = countif(HttpStatus in (401, 403, 404)),
            HoneyHits = countif(RequestUri has_any (honey)),
            UserAgents = make_set(UserAgent, 5)
          by ClientIp, bin(TimeGenerated, 1m)
| where Requests > 300 or Paths > 100 or HoneyHits > 0 or Errors > 50
| order by HoneyHits desc, Requests desc
"""),
        new("Web server process spawning a shell", "Microsoft Defender XDR (DeviceProcessEvents)",
            "Successful exploit leading to command execution through the web tier.",
            """
DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ ("w3wp.exe", "httpd.exe", "nginx.exe", "tomcat.exe", "java.exe", "node.exe", "php-cgi.exe", "dotnet.exe")
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "bash", "sh", "whoami.exe", "certutil.exe", "curl.exe", "bitsadmin.exe")
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, FileName, ProcessCommandLine, AccountName
| order by Timestamp desc
"""),
        new("Burst of secret-file reads", "Microsoft Defender XDR (DeviceFileEvents)",
            "Rapid access to configuration and credential files - matches agent secret harvesting after foothold.",
            """
DeviceFileEvents
| where Timestamp > ago(1d)
| where FileName in~ (".env", "appsettings.json", "web.config", "credentials", "config.json", "id_rsa", "secrets.json", ".git-credentials")
     or FileName endswith ".pfx" or FileName endswith ".pem" or FileName endswith ".kdbx"
| summarize Files = dcount(FolderPath), Sample = make_set(FolderPath, 10)
          by DeviceName, InitiatingProcessFileName, InitiatingProcessAccountName, bin(Timestamp, 5m)
| where Files >= 5
| order by Files desc
"""),
        new("Bulk Key Vault secret reads across vaults", "Microsoft Defender XDR (CloudKeyVaultEvents)",
            "One identity reading many secrets across several vaults in minutes - observed within 5 minutes of a leaked GitHub secret.",
            """
CloudKeyVaultEvents
| where Timestamp > ago(14d)
| where ActivityName in ("SecretGet", "SecretList", "KeyGet", "KeyUnwrap") and HttpStatusCode == 200
| summarize Reads = count(), Vaults = dcount(AzureResourceId), Operations = make_set(ActivityName),
            SourceIPs = make_set(IPAddress, 20)
          by AccountObjectId, AccountTenantId, bin(Timestamp, 15m)
| where Reads >= 20 and Vaults >= 3
| order by Reads desc
"""),
        new("App secret failure followed by success", "Microsoft Sentinel (AADServicePrincipalSignInLogs)",
            "Someone holds a stale/guessed secret (7000215/7000222) then succeeds - Microsoft calls failure-then-success 'urgent'.",
            """
let lookback = 14d;
let failures = AADServicePrincipalSignInLogs
| where TimeGenerated > ago(lookback) and ResultType in ("7000215", "7000222")
| project FailTime = TimeGenerated, AppId, ServicePrincipalName, FailIP = IPAddress, FailCode = ResultType;
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(lookback) and ResultType == "0"
| project SuccessTime = TimeGenerated, AppId, SuccessIP = IPAddress, ResourceDisplayName
| join kind=inner failures on AppId
| where SuccessTime between (FailTime .. FailTime + 6h)
| summarize FirstFail = min(FailTime), FirstSuccess = min(SuccessTime), FailIPs = make_set(FailIP, 10),
            SuccessIPs = make_set(SuccessIP, 10), Resources = make_set(ResourceDisplayName, 10)
          by AppId, ServicePrincipalName
| order by FirstSuccess desc
"""),
        new("One app identity fanning out across ARM, Key Vault, Storage and Graph", "Microsoft Sentinel (AADServicePrincipalSignInLogs)",
            "Agent mapping the estate: a single service principal requesting tokens for many resource types in a short window.",
            """
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(7d) and ResultType == "0"
| extend Res = case(ResourceDisplayName has "Windows Azure Service Management", "ARM",
                    ResourceDisplayName has "Key Vault", "KeyVault",
                    ResourceDisplayName has "Storage", "Storage",
                    ResourceDisplayName has "Microsoft Graph", "Graph",
                    ResourceDisplayName has_any ("Cognitive", "OpenAI", "AI"), "AI", "Other")
| summarize ResourceTypes = dcount(Res), Types = make_set(Res), IPs = make_set(IPAddress, 10), Count = count()
          by AppId, ServicePrincipalName, bin(TimeGenerated, 30m)
| where ResourceTypes >= 3
| order by ResourceTypes desc, Count desc
"""),
        new("Adaptive ARM retries (400 then success on same resource)", "Microsoft Sentinel (AzureActivity)",
            "Agents self-correct failed control-plane calls within ~30-80 s by switching API version. AzureActivity covers writes; use CloudAuditEvents in Defender XDR for reads.",
            """
AzureActivity
| where TimeGenerated > ago(7d) and isnotempty(Caller)
| extend StatusCode = tostring(Properties_d.statusCode)
| where StatusCode in ("BadRequest", "OK", "Created", "Accepted", "NoContent")
| sort by Caller asc, _ResourceId asc, TimeGenerated asc
| extend PrevStatus = prev(StatusCode), PrevCaller = prev(Caller), PrevRes = prev(_ResourceId), PrevTime = prev(TimeGenerated)
| where Caller == PrevCaller and _ResourceId == PrevRes and PrevStatus == "BadRequest" and StatusCode != "BadRequest"
      and TimeGenerated - PrevTime between (0s .. 2m)
| summarize SelfCorrections = count(), Resources = make_set(_ResourceId, 10), IPs = make_set(CallerIpAddress, 5) by Caller
| where SelfCorrections >= 3
| order by SelfCorrections desc
"""),
        new("ARTEX host artefacts (files, folders, branches)", "Microsoft Defender XDR (DeviceFileEvents)",
            "S-RM IR indicators: intent-numbered files i<n>, /opt/artex task folders, artex-wtest-* branches.",
            """
DeviceFileEvents
| where Timestamp > ago(30d)
| where FolderPath matches regex @"(?i)[\\/](opt[\\/])?artex[\\/]|[\\/]tasks?[\\/]\d+[\\/]i\d{3,5}[\\/]"
     or FileName matches regex @"(?i)(^|_)i\d{3,5}\.(asp|aspx|php|jsp|sh|py|ps1|js)$"
     or FolderPath has "artex-wtest-"
| project Timestamp, DeviceName, ActionType, FolderPath, FileName, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp desc
"""),
        new("ARTEX-tagged SQL / web payloads", "Microsoft Sentinel (W3CIISLog / AppServiceHTTPLogs / WAF)",
            "ARTEX tags its injection strings (e.g. ARTEX' UNION SELECT) and agents use <task>@example.invalid placeholder emails.",
            """
union isfuzzy=true
  (W3CIISLog | project TimeGenerated, ClientIP = cIP, Uri = strcat(csUriStem, "?", csUriQuery), UA = csUserAgent),
  (AppServiceHTTPLogs | project TimeGenerated, ClientIP = CIp, Uri = strcat(CsUriStem, "?", CsUriQuery), UA = UserAgent),
  (AzureDiagnostics | where Category == "ApplicationGatewayAccessLog" | project TimeGenerated, ClientIP = clientIP_s, Uri = requestUri_s, UA = userAgent_s)
| where TimeGenerated > ago(30d)
| extend U = url_decode(Uri)
| where U matches regex @"(?i)artx?'|example\.invalid|artex\d+@example\.com|/opt/artex"
     or UA matches regex @"\$\(|`|;\s*(curl|wget|bash|id|whoami)\b"
| summarize Hits = count(), Samples = make_set(U, 5), UAs = make_set(UA, 5) by ClientIP
| order by Hits desc
"""),
        new("Over-privileged OAuth apps (supply-chain exposure)", "Microsoft Defender XDR (OAuthAppInfo)",
            "Storm-0940 abused trusted multi-tenant vendor apps. Inventory high-privilege third-party apps before they are abused.",
            """
OAuthAppInfo
| where AppStatus == "Enabled" and PrivilegeLevel == "High"
| mv-expand Permission = Permissions
| extend PermissionName = tostring(Permission.PermissionName), PermissionType = tostring(Permission.PermissionType),
         PermLevel = tostring(Permission.PrivilegeLevel), Usage = tostring(Permission.UsageStatus)
| where PermLevel == "High"
| summarize HighPerms = make_set(PermissionName, 30), UnusedHighPerms = make_set_if(PermissionName, Usage == "NotInUse", 30)
          by AppName, OAuthAppId, ServicePrincipalId, AppOrigin, IsAdminConsented, VerifiedPublisher = tostring(VerifiedPublisher)
| order by array_length(HighPerms) desc
"""),
        new("Behavioural chain: enumerate -> probe -> authenticate from one source", "Microsoft Sentinel (correlation)",
            "Fingerprint-free rule: the same IP does web enumeration, exploit probing and identity authentication inside one hour.",
            """
let window = 1h;
let web = union isfuzzy=true
  (W3CIISLog | project TimeGenerated, IP = cIP, Path = csUriStem, Status = scStatus),
  (AzureDiagnostics | where Category == "ApplicationGatewayAccessLog" | project TimeGenerated, IP = clientIP_s, Path = requestUri_s, Status = toint(httpStatus_d))
| where TimeGenerated > ago(1d)
| summarize Paths = dcount(Path), Errors = countif(Status in (401, 403, 404)),
            Probes = countif(Path matches regex @"(?i)\.env|\.git/|swagger|openapi|\.\./|union.+select") by IP, Bin = bin(TimeGenerated, window)
| where Paths >= 100 or (Errors >= 50 and Probes >= 3);
let auth = SigninLogs
| where TimeGenerated > ago(1d)
| summarize Attempts = count(), Accounts = dcount(UserPrincipalName) by IP = IPAddress, Bin = bin(TimeGenerated, window);
web | join kind=inner auth on IP, Bin
| project Bin, IP, Paths, Errors, Probes, Attempts, Accounts
"""),
    ];

    /// <summary>
    /// Historical indicators from Microsoft Threat Intelligence (Oct-Nov 2026). Investigation only:
    /// S-RM observed ARTEX rotating to 50+ IPs within 10 minutes of a block, so never rely on these for prevention.
    /// </summary>
    public static IReadOnlyList<(string Indicator, string Type, string Context)> HistoricalIocs { get; } =
    [
        ("199.19.77.84", "IP", "Service principal sign-ins with stolen app credentials across tenants (from 2026-10-28)"),
        ("199.19.77.18", "IP", "Same campaign; Tor exit node - expect unrelated noise"),
        ("65.87.223.26", "IP", "Shell commands embedded in User-Agent; App Service token theft attempts"),
        ("157.22.126.128", "IP", "Reconnaissance of Azure AI workloads"),
        ("144.172.64.99", "IP", "Storm-0940 password spray (151k failures) and ConnectWise app abuse"),
        ("144.172.64.60", "IP", "Storm-0940 ConnectWise app sign-ins / Graph"),
        ("144.172.64.128", "IP", "Storm-0940 ConnectWise app sign-ins / Graph"),
        ("artex-enrich/1.0", "User agent", "ARTEX default (operators usually change it)"),
        ("norma/0.4", "User agent", "ARTEX web-fetch SDK; seen in the wild by S-RM"),
        ("python-urllib/3.12, python-requests/2.31.0, curl/7.88.1, azure-toolkit/1.0", "User agent", "Storm-0940 Graph activity via compromised apps"),
        ("506e08f9-6e9a-4da4-942b-a099a03644ae", "App ID", "ConnectWise Cloud Backup (compromised vendor app)"),
        ("24205314-2b89-4e07-a2a4-579e898a5640", "App ID", "ConnectWise - MS Teams"),
        ("0de14c77-b9b0-4137-9360-34878a929827", "App ID", "ConnectWise - MS Graph"),
        ("i<3-5 digits>, tasks/<id>/i<id>/, /opt/artex/", "Host artefact", "ARTEX intent/task working folders (S-RM)"),
        ("artex-wtest-<n>", "Git branch", "Disposable branches created by ARTEX (S-RM)"),
        ("<taskID>@example.invalid, <task>artex<n>@example.com", "Email", "Agent placeholder addresses (S-RM)"),
    ];

    /// <summary>Pre-approved containment decisions (agents move faster than human approval loops).</summary>
    public static IReadOnlyList<string> ContainmentPrinciples { get; } =
    [
        "Pre-approve automated actions (disable account/SP, revoke sessions, isolate host) for defined triggers - ARTEX reached privileged cloud access in under 3 hours and domain-wide compromise in 24 hours.",
        "Preserve evidence before irreversible changes: export the service principal, credentials, role assignments and sign-in/audit logs; do not delete enterprise apps as a first response.",
        "Remove every credential on an affected app (secrets, certificates, federated credentials) - including ones the attacker added. Issued tokens stay valid until expiry.",
        "Rotate everything in any Key Vault the affected identity could read, plus credentials found in accessed documents.",
        "Expect re-entry: ARTEX regained access three times in one case. Hunt for planted secrets, role grants, OAuth consents and new VMs after each containment.",
        "Do not rely on IP blocks: block exact IOC IPs in workload-identity CA, but alert on behaviour sequences instead of fingerprints.",
        "MSPs: review Partner Center, GDAP relationships and customer tenants; notify affected customers.",
    ];

    public static IReadOnlyList<GuidanceLink> Guidance { get; } =
    [
        // Securing privileged access
        new("Securing privileged access", "Privileged access overview", "Strategy for protecting admin accounts, devices and intermediaries - the top ARTEX target after credential theft.", Learn + "security/privileged-access-workstations/overview"),
        new("Securing privileged access", "Privileged access strategy", "End-to-end Zero Trust session model for privileged access.", Learn + "security/privileged-access-workstations/privileged-access-strategy"),
        new("Securing privileged access", "Rapid modernization plan (RaMP)", "Prioritized checklist to quickly reduce privileged exposure.", Learn + "security/privileged-access-workstations/security-rapid-modernization-plan"),
        new("Securing privileged access", "Success criteria", "How to measure that privileged access controls are working.", Learn + "security/privileged-access-workstations/privileged-access-success-criteria"),
        new("Securing privileged access", "Security levels", "Enterprise / specialized / privileged levels for accounts, devices and intermediaries.", Learn + "security/privileged-access-workstations/privileged-access-security-levels"),
        new("Securing privileged access", "Privileged accounts", "Separate, cloud-only, phishing-resistant admin accounts.", Learn + "security/privileged-access-workstations/privileged-access-accounts"),
        new("Securing privileged access", "Intermediaries", "Secure VPNs, jump servers and remote access paths agents pivot through.", Learn + "security/privileged-access-workstations/privileged-access-intermediaries"),
        new("Securing privileged access", "Interfaces", "Protect admin portals and APIs the agent will try to reach.", Learn + "security/privileged-access-workstations/privileged-access-interfaces"),
        new("Securing privileged access", "Privileged access devices (PAW)", "Dedicated hardened devices for admin work.", Learn + "security/privileged-access-workstations/privileged-access-devices"),
        new("Securing privileged access", "Deployment", "Step-by-step PAW / privileged access deployment.", Learn + "security/privileged-access-workstations/privileged-access-deployment"),
        new("Securing privileged access", "Securing privileged access for hybrid and cloud (Entra)", "Entra-specific privileged access roadmap.", Learn + "entra/identity/role-based-access-control/security-planning"),
        new("Securing privileged access", "Entra role best practices", "Least privilege, limit Global Administrators, use PIM.", Learn + "entra/identity/role-based-access-control/best-practices"),
        new("Securing privileged access", "Emergency access accounts", "Break-glass accounts excluded correctly from CA and monitored.", Learn + "entra/identity/role-based-access-control/security-emergency-access"),
        new("Securing privileged access", "Delegate app management roles", "Avoid granting broad app admin rights that let attackers add credentials.", Learn + "entra/identity/role-based-access-control/delegate-app-roles"),
        new("Securing privileged access", "Privileged Identity Management", "Just-in-time, approval-gated role activation (ARTEX mitigation).", Learn + "entra/id-governance/privileged-identity-management/pim-configure"),
        new("Securing privileged access", "Windows LAPS", "Unique rotated local admin passwords stop lateral movement.", Learn + "windows-server/identity/laps/laps-overview"),

        // Entra ID security
        new("Entra ID security", "Phishing-resistant MFA for admins", "ARTEX mitigation: require phishing-resistant strength for admin roles.", Learn + "entra/identity/conditional-access/policy-admin-phish-resistant-mfa"),
        new("Entra ID security", "MFA strength for all users", "ARTEX mitigation: require MFA for every sign-in.", Learn + "entra/identity/conditional-access/policy-all-users-mfa-strength"),
        new("Entra ID security", "Block legacy authentication", "Legacy protocols bypass MFA and are the first thing sprayed.", Learn + "entra/identity/conditional-access/policy-block-legacy-authentication"),
        new("Entra ID security", "Conditional Access for workload identities", "Restrict service principals to known locations (stolen secrets become useless elsewhere).", Learn + "entra/identity/conditional-access/workload-identity"),
        new("Entra ID security", "Token protection", "Bind sign-in tokens to the device to defeat token replay.", Learn + "entra/identity/conditional-access/concept-token-protection"),
        new("Entra ID security", "Continuous access evaluation", "Revoke sessions near-real-time when risk changes.", Learn + "entra/identity/conditional-access/concept-continuous-access-evaluation"),
        new("Entra ID security", "Risk-based policies", "Sign-in and user risk policies (ID Protection).", Learn + "entra/id-protection/howto-identity-protection-configure-risk-policies"),
        new("Entra ID security", "Workload identity risk", "Detects leaked credentials and anomalous service principal activity.", Learn + "entra/id-protection/concept-workload-identity-risk"),
        new("Entra ID security", "Password protection (banned passwords)", "Blocks the weak passwords agents spray.", Learn + "entra/identity/authentication/concept-password-ban-bad"),
        new("Entra ID security", "Smart lockout", "Throttles machine-speed password guessing.", Learn + "entra/identity/authentication/howto-password-smart-lockout"),
        new("Entra ID security", "Authentication strengths", "Define which methods satisfy MFA (passkeys, WHfB, FIDO2).", Learn + "entra/identity/authentication/concept-authentication-strengths"),
        new("Entra ID security", "App secret and certificate standards", "App management policies: block password secrets and long lifetimes.", Learn + "entra/identity/enterprise-apps/tutorial-enforce-secret-standards"),
        new("Entra ID security", "Configure user consent", "Stop users consenting to malicious multi-tenant apps.", Learn + "entra/identity/enterprise-apps/configure-user-consent"),
        new("Entra ID security", "Security operations: applications", "What to monitor for app and service principal abuse.", Learn + "entra/architecture/security-operations-applications"),
        new("Entra ID security", "Security operations guide", "Entra monitoring baseline for SOCs.", Learn + "entra/architecture/security-operations-introduction"),
        new("Entra ID security", "Secure best practices", "Tenant-wide hardening guidance.", Learn + "entra/architecture/secure-best-practices"),
        new("Entra ID security", "Configure Entra security", "Security configuration checklist for tenants.", Learn + "entra/fundamentals/configure-security"),
        new("Entra ID security", "Graph activity logs", "Required to hunt API-driven agent activity.", Learn + "graph/microsoft-graph-activity-logs-overview"),
        new("Entra ID security", "Diagnostic settings", "Stream sign-in, audit and SPN logs to Sentinel/Log Analytics.", Learn + "entra/identity/monitoring-health/howto-configure-diagnostic-settings"),

        // Intune
        new("Intune", "Endpoint Privilege Management", "Remove standing local admin; elevate per-app with approval.", Learn + "intune/intune-service/protect/epm-overview"),
        new("Intune", "Security baselines", "Microsoft-recommended Windows/Defender/Edge settings.", Learn + "intune/intune-service/protect/security-baselines"),
        new("Intune", "Device compliance", "Compliance feeds Conditional Access 'require compliant device'.", Learn + "intune/intune-service/protect/device-compliance-get-started"),
        new("Intune", "Attack surface reduction rules", "Block Office/script/LSASS abuse used after foothold.", Learn + "intune/intune-service/protect/endpoint-security-asr-policy"),
        new("Intune", "Windows LAPS policy", "Deploy LAPS via Intune.", Learn + "intune/intune-service/protect/windows-laps-policy"),
        new("Intune", "EDR policy", "Onboard devices to Defender for Endpoint.", Learn + "intune/intune-service/protect/endpoint-security-edr-policy"),
        new("Intune", "App Control for Business", "Allow-list executables so dropped agent tooling cannot run.", Learn + "intune/intune-service/protect/endpoint-security-app-control-policy"),
        new("Intune", "Conditional Access with Intune", "Common patterns combining compliance and CA.", Learn + "intune/intune-service/protect/conditional-access-intune-common-ways-use"),
        new("Intune", "Multi Admin Approval", "Second admin must approve wipes, scripts and app deployments - stops a single stolen admin.", Learn + "intune/intune-service/fundamentals/multi-admin-approval"),
        new("Intune", "Intune RBAC", "Scope Intune admins with least privilege.", Learn + "intune/intune-service/fundamentals/role-based-access-control"),
        new("Intune", "WSL settings in Intune", "Control WSL, a common place to run Linux agent tooling.", Learn + "windows/wsl/intune"),

        // AI agent security - new features
        new("AI agent security (new)", "Microsoft Entra Agent ID", "Give your own AI agents managed identities with lifecycle and governance.", Learn + "entra/agent-id/identity-professional/microsoft-entra-agent-identities-for-ai-agents"),
        new("AI agent security (new)", "Conditional Access for agents", "Apply CA policies to agent identities.", Learn + "entra/identity/conditional-access/agent-id"),
        new("AI agent security (new)", "Conditional Access optimization agent", "Security Copilot agent that finds CA gaps.", Learn + "entra/security-copilot/conditional-access-agent-optimization"),
        new("AI agent security (new)", "Prompt Shield in Global Secure Access", "Network-level prompt-injection protection for AI apps.", Learn + "entra/global-secure-access/how-to-ai-prompt-shield"),
        new("AI agent security (new)", "Defender for Cloud AI threat protection", "Detects jailbreaks, data leakage and credential theft in AI workloads.", Learn + "azure/defender-for-cloud/ai-threat-protection"),
        new("AI agent security (new)", "DSPM for AI (Purview)", "Discover and govern sensitive data used by AI.", Learn + "purview/dspm-for-ai"),
        new("AI agent security (new)", "Agentic security overview", "Microsoft's model for defending against and with agents.", Learn + "security/agentic-security/agentic-security-overview"),
        new("AI agent security (new)", "Recon agent", "Continuously maps external exposure the way ARTEX does - from the defender side.", Learn + "security/agentic-security/recon-agent"),

        // ARTEX mitigations (web/API/edge)
        new("ARTEX mitigations", "Defender EASM discovery", "Know your internet-facing surface before the agent does.", Learn + "azure/external-attack-surface-management/what-is-discovery"),
        new("ARTEX mitigations", "Application Gateway rate limiting", "Per-client rate limits to slow machine-speed recon.", Learn + "azure/web-application-firewall/ag/rate-limiting-overview"),
        new("ARTEX mitigations", "Front Door rate limiting", "Edge rate limits at global scale.", Learn + "azure/web-application-firewall/afds/waf-front-door-rate-limit"),
        new("ARTEX mitigations", "Bot protection", "Managed bot rule set for known bad bots.", Learn + "azure/web-application-firewall/ag/bot-protection-overview"),
        new("ARTEX mitigations", "WAF JavaScript challenge", "Friction tier: non-browser agents fail the challenge.", Learn + "azure/web-application-firewall/waf-javascript-challenge"),
        new("ARTEX mitigations", "APIM OWASP API threats", "Validate content, rate limit and hide error detail on APIs.", Learn + "azure/api-management/mitigate-owasp-api-threats"),
        new("ARTEX mitigations", "Automatic attack disruption", "Defender XDR automatically contains compromised users/devices.", Learn + "defender-xdr/automatic-attack-disruption"),
        new("ARTEX mitigations", "Reduce breach damage (Zero Trust)", "Limit blast radius when an agent gets in.", Learn + "security/zero-trust/adopt/prevent-reduce-business-damage-breach-infrastructure"),
        new("ARTEX mitigations", "Attack paths (Exposure Management)", "See chains from exposed asset to crown jewels.", Learn + "security-exposure-management/work-attack-paths-overview"),
        new("ARTEX mitigations", "ASR rules reference", "Which ASR rules block post-exploitation behaviour.", Learn + "defender-endpoint/attack-surface-reduction-rules-reference"),
        new("ARTEX mitigations", "Tamper protection", "Stop attackers disabling Defender.", Learn + "defender-endpoint/tamper-protection-overview"),
        new("ARTEX mitigations", "Defender for Identity", "Detect on-prem AD reconnaissance and lateral movement.", Learn + "defender-for-identity/deploy/deploy-defender-identity"),
        new("ARTEX mitigations", "ARTEX threat blog", "Source threat intelligence for this module.", "https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/"),
        new("ARTEX mitigations", "Agentic AI tooling abusing exposed secrets", "GitHub secret harvesting to Key Vault exfiltration in five minutes.", "https://www.microsoft.com/en-us/security/blog/2026/11/05/threat-actors-use-agentic-ai-tooling-to-find-and-abuse-exposed-secrets/"),
        new("ARTEX mitigations", "Storm-0940 ARTEX supply-chain campaign", "Compromised multi-tenant vendor app used against 2,250+ tenants.", "https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/"),

        // Secrets & workload identity hygiene (Nov 2026 guidance)
        new("Secrets & workload identities", "Migrate apps away from secrets", "Managed identities / federated credentials remove secrets ARTEX can harvest.", Learn + "entra/identity/enterprise-apps/migrate-applications-from-secrets"),
        new("Secrets & workload identities", "App management policies", "Block new password secrets and cap secret lifetime tenant-wide.", Learn + "entra/identity/enterprise-apps/configure-app-management-policies"),
        new("Secrets & workload identities", "Defender for Cloud secrets scanning", "Finds secrets on VMs, containers and code repos.", Learn + "azure/defender-for-cloud/secrets-scanning"),
        new("Secrets & workload identities", "GitHub Advanced Security for Azure DevOps", "Secret scanning + push protection for ADO repos.", Learn + "azure/devops/repos/security/github-advanced-security-secret-scanning"),
        new("Secrets & workload identities", "GitHub secret scanning", "Enable push protection and public leak monitoring.", "https://docs.github.com/en/code-security/secret-scanning/introduction/about-secret-scanning"),
        new("Secrets & workload identities", "Defender for Key Vault", "Alerts on unusual secret listing and high-volume access.", Learn + "azure/defender-for-cloud/defender-for-key-vault-introduction"),
        new("Secrets & workload identities", "Azure RBAC best practices", "Least privilege for service principals on subscriptions.", Learn + "azure/role-based-access-control/best-practices"),
        new("Secrets & workload identities", "Least-privileged roles by task", "Pick the smallest Entra role for each admin task.", Learn + "entra/identity/role-based-access-control/delegate-by-task"),
        new("Secrets & workload identities", "VM Run Command", "Abused by agents via compromised apps - restrict who can invoke it.", Learn + "azure/virtual-machines/run-command-overview"),
        new("Secrets & workload identities", "Azure Backup protection", "Protect backups from agents that target recovery infrastructure.", Learn + "azure/backup/azure-backup-data-protection-best-practices"),

        // Response & AI visibility
        new("Response", "Compromised & malicious app playbook", "Step-by-step investigation for abused OAuth apps / service principals.", Learn + "security/operations/incident-response-playbook-compromised-malicious-app"),
        new("Response", "CSP / MSP security best practices", "GDAP and Partner Center hygiene against supply-chain abuse.", Learn + "partner-center/security/csp-security-best-practices"),
        new("Response", "Defender for Cloud Apps cloud discovery", "Inventory unmanaged apps that could hold your data.", Learn + "defender-cloud-apps/set-up-cloud-discovery"),
        new("AI agent security (new)", "Security Dashboard for AI", "Unified AI asset and risk posture across Defender, Entra and Purview.", Learn + "security/security-for-ai/security-dashboard-for-ai"),
        new("AI agent security (new)", "Enable AI threat protection", "Turn on Defender for Cloud AI workload protection - ARTEX hunts AI keys.", Learn + "azure/defender-for-cloud/ai-onboarding"),
        new("Response", "Sentinel solutions catalog", "Deploy Sentinel Deception (HoneyTokens) and identity solutions.", Learn + "azure/sentinel/sentinel-solutions-catalog"),
    ];

    /// <summary>Only Microsoft-owned HTTPS links may be opened from the UI.</summary>
    public static bool IsTrustedLink(string url)
        => Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps &&
           (uri.Host.Equals("learn.microsoft.com", StringComparison.OrdinalIgnoreCase) ||
            uri.Host.Equals("www.microsoft.com", StringComparison.OrdinalIgnoreCase) ||
            uri.Host.Equals("docs.github.com", StringComparison.OrdinalIgnoreCase));
}
