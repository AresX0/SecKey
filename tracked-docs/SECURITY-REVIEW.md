# SecKey Security Review — 2026-12-12

Scope: full on-disk review of `source/`, `IntuneApps/`, `RemediationScripts/`, `JSON/`, `archive/` (pattern search only), plus the ARTEX threat-model lens from Microsoft Threat Intelligence (2026-11-25).
Remediation steps for every finding: [AGENTIC-AI-REMEDIATION-PLAN.md](AGENTIC-AI-REMEDIATION-PLAN.md) (Part A, tasks A1–A12).

## Findings

| # | Severity | File | Lines | Vulnerability | Confidence | Plan task |
|---|----------|------|-------|---------------|------------|-----------|
| 1 | 🟠 HIGH | `IntuneApps/Install-SecKeyModule/Source/public/utilities/Import-PAWDeployment.ps1` (+ `Invoke-PAWDeploymentCleanup.ps1`, `public/Intune/Import-DeviceConfigurationList.ps1`, `Install-SecKeyModule.ps1`) | 105-137; 134; 53-60; 596-600 | `Invoke-Expression` on strings built from JSON under `C:\REPO\SecKey`, a folder created with default (Authenticated Users: Modify) ACLs. A local low-privilege process can plant a manifest that executes in the next tenant admin's `Connect-MgGraph` session. | 8/10 | A1 |
| 2 | 🟠 HIGH | `RemediationScripts/VSCode-Updater/Remediation.ps1` (+ `IntuneApps/Install-VSCode/Source/Install-VSCode.ps1`) | 3-5, 43; 361-401 | Downloads `Install-VSCode.ps1` from a mutable `master` branch, no hash/signature check, patches it at a hard-coded line, executes as SYSTEM on the Intune remediation schedule. | 9/10 | A2 |
| 3 | 🟡 MEDIUM | `IntuneApps/Install-PowerShellModules/Source/Install-PowerShellModules.ps1` (+ `Install-SecKeyModule.ps1`) | 795, 808, 926, 977-1003; 384, 397, 493-494, 544-548 | `Install-Module` with no `-RequiredVersion`, PSGallery set Trusted machine-wide, persistent SYSTEM task `UPDATE-PSMODULES` running `Update-Module -Force` weekly; list includes retired `AzureAD`, `AzureADPreview`, `MSOnline`, PIM module. | 8/10 | A3 |
| 4 | 🟡 MEDIUM | `IntuneApps/Install-BicepPSModule/Source/Install-BicepPSModule.ps1` | 119-123 | Unpinned `releases/latest` binary downloaded with no SHA-256 or Authenticode check, then added to user PATH. | 8/10 | A4 |
| 5 | 🟡 MEDIUM | `source/SecKey.App/ViewModels/SecurityVaultViewModel.cs` | 214-233, 262-266 | Vault master password stored as unsalted `SHA256(password)`; password derives no key (DPAPI only); lock bypassed by deleting `vault.master.hash`. | 9/10 | A5 |
| 6 | 🟡 MEDIUM | `IntuneApps/Install-SetBDEPinTool/Source/Install-SetBDEPinTool.ps1`, `UserInteract-EnterBitlockerPin.ps1`, `BackgroundWatcher-ImplementUserPin.ps1` | 873-876; 492, 507; 39, 129, 195-198 | BitLocker PIN encrypted with a shared AES key readable by all Users; PIN artefact left in HKCU when the SYSTEM task fails. | 8/10 | A6 |
| 7 | ⚪ LOW | `source/SecKey.Core/Services/SystemAuditService.cs`; `source/SecKey.App/ViewModels/SshKeyManagerViewModel.cs` | 1343; 44-48 | New password / passphrase passed on process command lines (4688, Sysmon, EDR visible); `KeyName` not validated (path traversal into `-f`); `ssh-keygen` resolved via PATH. | 9/10 | A7 |
| 8 | ⚪ LOW | `IntuneApps/Install-SecKeyModule/Source/private/AzureAD/New-Password.ps1`; `public/AzureAD/Set-AADUser.ps1` | 50-52; 25-31 | Break-glass initial password generated with `Get-Random` (System.Random), no `ForceChangePasswordNextSignIn`. .NET port is correct. | 9/10 | A8 |
| 9 | ⚪ LOW | `source/installer/build-msi.ps1`; `source/installer/publish-release-asset.ps1` | whole file | No Authenticode signing of EXE/MSI; the in-app updater's publisher check therefore always fails, making auto-update inert. | 9/10 | A9 |
| 10 | ⚪ LOW | `source/SecKey.Graph/GraphHttpClient.cs` | `MakeUrl` (~60) | Absolute URLs pass through unchecked on `Get/Post/Patch/Put/DeleteAsync`; only `PagedAsync` enforces `graph.microsoft.com` before attaching the bearer token. | 8/10 | A10 |
| 11 | ⚪ LOW | `source/SecKey.Core/Services/SystemAuditService.cs` | `FixIssue` (~1395) | Elevated `cmd.exe /c {FixAction}` executor; values are constants today but `FixAction` is a public settable string. | 7/10 | A11 |
| 12 | ⚪ LOW | `archive/SecKey-PowerShell/`, `archive/newPaw/PAWCSM/` | — | Same `Invoke-Expression` / unverified-download patterns as #1–#2. Not packaged in the MSI but runnable from a clone. | 8/10 | A12 |

## Positive controls observed

- MSAL public/confidential client flows only; no tokens or secrets persisted; no hard-coded tenant IDs or secrets in the tree.
- `GraphHttpClient.PagedAsync` validates `@odata.nextLink` host/scheme/port/userinfo and detects pagination loops.
- Auto-updater: HTTPS GitHub API, 2 GiB cap, GitHub SHA-256 digest required, size check, Authenticode `Valid` + signer match, ZIP refused.
- .NET process execution uses `ArgumentList` / `-EncodedCommand` with input blocklists; `RandomNumberGenerator` for secrets; PBKDF2-SHA256 (100k) + AES for file encryption; DPAPI for credential storage.
- Secure Browser containers: `cap_drop ALL`, `no-new-privileges`, read-only root, seccomp, resource limits, pinned images.
- Policy exports contain no secrets; CA ships report-only with break-glass exclusions; Defender/ASR in block mode; firewall on all profiles.
- All NuGet versions pinned; MSAL 4.66.2 / Azure.Identity 1.13.1 post-date CVE-2024-35255; Git-for-Windows installer verified against published SHA-256 with TLS 1.2 pinned.

## Coverage notes

- `archive/` (771 scripts) reviewed by pattern search only.
- JSON policy exports reviewed by automated scans for secrets, tenant identifiers and weakened controls, not line-by-line.
- CrowdStrike ARTEX articles returned navigation only during research; findings there are unverified.

## Agentic-AI threat context

ARTEX-style frameworks do not introduce new techniques; they chain existing ones at machine speed and specifically harvest writable config paths, unpinned supply-chain downloads, and stored secrets. Findings #1–#4 and #6 are precisely that class of exposure on managed endpoints; #5 and #7 expose secrets to any local process; #9–#11 are defence-in-depth gaps in the tool itself. The feature backlog for detecting and remediating such attacks is in Part B of the remediation plan.

## Remediation status

Code and documentation remediation has been implemented for findings A1–A12. Validation completed: 116 .NET tests pass; changed PowerShell scripts parse; SSH key generation uses `SSH_ASKPASS` over a random current-user-only named pipe and has been verified on OpenSSH for Windows 9.5p2 with both correct- and incorrect-passphrase checks. Starting with v1.0.6, releases are Authenticode-signed (self-signed `CN=PlatypusTools` certificate; clients must trust the published `SecKey-CodeSigning.cer`). BitLocker PIN delivery still requires an Intune-managed device integration test.
