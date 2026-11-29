# SecKey AI Agent Defense (ARTEX)

The **AI Agent Defense (ARTEX)** page (sidebar → *Security & Analysis*) adds defensive tooling against agentic AI attack frameworks such as ARTEX. It is written natively in C#/.NET, does everything offline except for read-only Microsoft Graph posture checks, and contains **no offensive, scanning-of-others, or crawling functionality**.

## Tabs

| Tab | What it does |
| --- | --- |
| **Traffic Analyzer** | Scores clients in IIS/W3C, Apache/Nginx, CSV and JSON-lines logs (Front Door, Application Gateway, APIM exports). Weighted signals follow the Agent Traffic Disruption model: honey paths, instruction traps, canary reuse, ARTEX-tagged payloads (`ARTEX'`, `/opt/artex`, `artex-wtest-*`), adaptive 400→200 retries, timing entropy, HTML-without-assets, IDOR enumeration, secret-file probing, and user-agent hints. Hint-only sessions are capped below tier 2; tier 4 (deceive/sinkhole) requires a high-confidence trigger. Credentials found in logs are redacted, and the CSV export blocks formula injection. |
| **Exposure Scanner** | Scans a local folder for exposed secrets that agents harvest, including Entra client secrets, Storage/SAS/Service Bus keys, Azure AI keys, Azure DevOps PATs, GitHub/OpenAI/Anthropic/Google/AWS/Slack tokens, and private keys. It also finds ARTEX host artifacts such as `i<n>` intent files, `/opt/artex` task folders, and `artex-wtest` branches. Previews are redacted, and junctions and symlinks are never followed. |
| **Defense Templates** | Generates an Azure Front Door WAF policy, an Application Gateway WAF policy, an API Management policy, ModSecurity/CRS rules, and **Microsoft Sentinel analytics rules (ARM)**. WAFs start in Detection mode and Sentinel rules deploy disabled. All inputs are validated against injection. |
| **Hunting & IOCs** | 15 KQL hunts across Sentinel and Defender XDR: password spray, agent user agents in Graph activity, credential-added-then-role, SPN 7000215/7000222-then-success, Key Vault bulk reads, multi-service fan-out, adaptive ARM retries, ARTEX host artifacts and payloads, over-privileged OAuth apps, and enumerate→probe→authenticate. Also includes historical ARTEX IOCs for investigation only. |
| **Containment Playbook** | Generates a Microsoft Graph PowerShell script that runs as a **dry run unless `-Execute` is passed**. It preserves evidence first (SP, app, roles, grants, owners, FICs, sign-ins, audits), then disables the SP, removes secrets, certificates and federated credentials, revokes user sessions, and creates **report-only** Conditional Access IP blocks for users and workload identities. Inputs are strictly validated: GUIDs, UPNs, and up to 50 public IPs. |
| **Identity & Privileged Access** | Read-only posture checks: CA MFA for all users, phishing-resistant admin strength, legacy authentication, risk policies, workload-identity CA, compliant devices for admins, security defaults, user consent and app registration, Global Admin count, SPs in privileged roles, app secrets (lifetime, expired, **added in the last 14 days**), **third-party and tenant apps holding high-impact Graph permissions**, app management policy, password protection, Intune compliance, and LAPS/ASR/EDR/baselines/App Control/EPM. Manual items cover diagnostic settings, attack disruption, repo secret scanning, Defender for Cloud plans, and pre-approved containment. |
| **Guidance** | Public Microsoft Learn, Microsoft Security Blog and GitHub Docs resources covering privileged access, identity, Intune, AI security, secrets and response. The right panel highlights recommendations with links to their public sources. Only HTTPS links on `learn.microsoft.com`, `www.microsoft.com` or `docs.github.com` can be opened. |

## Permissions

The posture checks use the delegated read scopes `Policy.Read.All`, `RoleManagement.Read.Directory` and `AuditLog.Read.All`, in addition to the application's other sign-in permissions. The signed-in account also needs appropriate directory roles; for example, reading audit logs supports the Security Reader or Reports Reader role. Controls the account cannot read are marked *NotEvaluated* and do not stop the run. App-only sign-in requires the corresponding application permissions.

The credential-addition check compares credential identifiers in available Entra audit events, not credential validity start dates. Ambiguous events are flagged for manual review and the scan stops after 20,000 events. Audit retention can be shorter than 14 days (for example, seven days with Entra ID Free), so no result establishes complete 14-day coverage. See [Microsoft Entra data retention](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-reports-data-retention).

The generated containment script requests its own scopes when an administrator runs it; user evidence additionally requires `UserAuthenticationMethod.Read.All`. It follows Graph evidence pages only on the Microsoft Graph HTTPS host and stops before containment if evidence collection fails. Even empty evidence collections are saved. Review the script and permissions before execution; the default dry run makes no containment changes.

## Threat intelligence incorporated

- Microsoft Security Blog: *What defenders need to know about ARTEX* (2026-11-25)
- Microsoft Security Blog: *Threat actors use agentic AI tooling to find and abuse exposed secrets* (2026-11-05)
- Microsoft Security Blog: *Storm-0940 uses ARTEX… ConnectWise supply-chain compromise* (2026-10-21)
- S-RM: *Artex in the wild: lessons from responding to agentic AI attacks*
- ZeroThreat: *ARTEX attacks: how they work and how to defend against them*

Key automation driven by these sources:
- IP blocks alone fail (ARTEX rotated to 50+ IPs within 10 minutes), so detections are behavioral.
- Evidence comes before deletion.
- Vendor multi-tenant apps are reviewed separately.
- Recently added credentials are flagged.
- Containment is pre-approved.

## Change log (tracked proposals and fixes)

### Security fixes
| Item | Status |
| --- | --- |
| `GraphHttpClient.PagedAsync` followed `@odata.nextLink` to any host and sent the bearer token. It is now restricted to `https://graph.microsoft.com`. | Done |
| Updater supply-chain hardening and vulnerable NuGet packages (earlier commit `8407ed0`). `dotnet list package --vulnerable --include-transitive` is clean. | Done |
| The installed app could not find `IntuneWinAppUtil.exe` (it used the dev-only path). It now resolves from the install directory. | Done |

### Installer
| Item | Status |
| --- | --- |
| `build-msi.ps1` fails the build if any required publish file or folder (IntuneWinAppUtil, SecureBrowser assets, JSON, IntuneApps, RemediationScripts) is missing | Done |
| Docker Desktop is documented as a non-redistributable prerequisite for Secure Browser | Done |

### New features
| Item | Status |
| --- | --- |
| Agent traffic analyzer with ARTEX signals | Done |
| WAF / APIM / ModSecurity template generator | Done |
| Sentinel analytics-rule ARM export | Done |
| Exposed-secret and ARTEX artifact scanner | Done |
| Hunting queries v1 + v2 and historical IOC catalog | Done |
| Evidence-first containment playbook generator | Done |
| Entra / Intune / privileged-access posture checks, including OAuth and vendor app permissions | Done |
| Verified Microsoft guidance catalog | Done |
| GUI page with seven tabs, navigation, and DI wiring | Done |
| Unit tests (analyzer, templates, scanner, playbook, Sentinel export, link allow-list, nextLink host, posture evaluators) | Done |

### Recommended follow-ups (not implemented)
- Write-capable remediation from the UI (for example, enabling app management policy) would need an approval workflow and additional scopes. For now these actions are provided as reviewed scripts.
- Azure Resource Manager posture checks (Defender for Cloud plans, Run Command RBAC, Key Vault firewall) would need Azure RBAC and ARM token support.
- GitHub and Azure DevOps organization secret-scanning status would need separate tokens.
