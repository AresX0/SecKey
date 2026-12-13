# SecKey — Agentic-AI (ARTEX) Hardening & Remediation Plan

**Audience:** an AI coding assistant (or junior engineer) executing tasks one at a time.
**Date:** 2026-12-12
**Scope:** the SecKey repository (`source/`, `IntuneApps/`, `RemediationScripts/`, `JSON/`).

This document has two parts:

- **Part A — Fix the code.** Twelve findings from the initial review. Each task is self-contained: exact file, what to change, how to verify, and a *done* checklist. Do the tasks in order; do not skip the verification step.
- **Part B — Build out the app.** Every detection, posture, deployment, and response capability SecKey could add to look for and remediate agentic-AI attacks like ARTEX, with the existing feature it extends and the public source it is based on.

Threat intelligence incorporated: Microsoft Threat Intelligence *What defenders need to know about ARTEX* (2026-11-25) and its companion posts (2026-10-21 Storm-0940/ConnectWise, 2026-11-05 exposed secrets, 2026-11-06 Storm-3358, 2026-12-08 ClickFix/OpenCode, 2026-12-11 Beyond patching); Google GTIG *ARTEX and Friends*; Palo Alto Unit 42 *Recent Trends and Tactics of Agentic AI Attacks*; Anthropic GTG-1002 disclosure; FBI PSA 261205; CISA/NSA/NCSC *Careful Adoption of Agentic AI Services*; OWASP Top 10 for Agentic Applications 2026; Microsoft Learn (Entra Agent ID, Conditional Access for agents, Defender AI-agent runtime protection). Full URL list is in §B.9.

---

## Ground rules for the executing AI

1. **One task at a time.** Finish the *Verify* and *Done when* sections before moving on.
2. **Never widen scope.** If you see something else broken, write it in a "Follow-ups" note at the bottom of this file; do not fix it in the same change.
3. **Build and test command (run from `source/`):**
   ```powershell
   dotnet build SecKey.slnx -c Debug
   dotnet test SecKey.Tests/SecKey.Tests.csproj -c Debug
   ```
   Both must succeed before a task is *done*. Tests are xUnit; new test files go in `source/SecKey.Tests/`.
4. **PowerShell scripts** cannot be unit-tested in this repo. Verify them with `pwsh -NoProfile -Command "[scriptblock]::Create((Get-Content -Raw '<file>')) | Out-Null"` (parse check) and by reading the diff twice.
5. **Do not commit secrets, tenant IDs, or real IP addresses** other than those already published in `AgentDefenseCatalog.HistoricalIocs`.
6. **Do not change behaviour that tests already lock in** (`AgentDefenseTests.cs`, `AgentDefenseContainmentTests.cs`, `SecureBrowserServiceTests.cs`). If a test fails after your change, your change is wrong — not the test.
7. **When you are unsure, stop and ask.** Do not guess at Graph permissions, ACL syntax, or cryptographic parameters.

---

# Part A — Code remediation tasks

Severity key: 🔴 Critical · 🟠 High · 🟡 Medium · ⚪ Low

| # | Sev | Area | File(s) | Summary |
|---|-----|------|---------|---------|
| A1 | 🟠 | PowerShell module | `IntuneApps/Install-SecKeyModule/Source/public/utilities/Import-PAWDeployment.ps1`, `Invoke-PAWDeploymentCleanup.ps1`, `public/Intune/Import-DeviceConfigurationList.ps1`, `Install-SecKeyModule.ps1` | `Invoke-Expression` on JSON-derived strings from a world-writable folder → tenant-admin code execution |
| A2 | 🟠 | Remediation script | `RemediationScripts/VSCode-Updater/Remediation.ps1`, `IntuneApps/Install-VSCode/Source/Install-VSCode.ps1` | Downloads and runs an unpinned, unverified script from a `master` branch as SYSTEM |
| A3 | 🟡 | Intune app | `IntuneApps/Install-PowerShellModules/Source/Install-PowerShellModules.ps1`, `Install-SecKeyModule.ps1` | Unpinned `Install-Module` + weekly SYSTEM `Update-Module -Force` task; retired AzureAD/MSOnline modules |
| A4 | 🟡 | Intune app | `IntuneApps/Install-BicepPSModule/Source/Install-BicepPSModule.ps1` | Unverified `latest` binary download added to PATH |
| A5 | 🟡 | WPF app | `source/SecKey.App/ViewModels/SecurityVaultViewModel.cs` | Vault master password stored as unsalted SHA-256; lock is bypassable |
| A6 | 🟡 | Intune app | `IntuneApps/Install-SetBDEPinTool/Source/*.ps1` | BitLocker PIN encrypted with a world-readable AES key; not cleaned on failure |
| A7 | ⚪ | WPF app | `source/SecKey.Core/Services/SystemAuditService.cs`, `source/SecKey.App/ViewModels/SshKeyManagerViewModel.cs` | Passwords/passphrases on process command lines; unvalidated key name; PATH-resolved binary |
| A8 | ⚪ | PowerShell module | `IntuneApps/Install-SecKeyModule/Source/private/AzureAD/New-Password.ps1`, `public/AzureAD/Set-AADUser.ps1` | Break-glass password from non-CSPRNG `Get-Random`; no force-change |
| A9 | ⚪ | Installer | `source/installer/build-msi.ps1`, `publish-release-asset.ps1` | No Authenticode signing → updater's publisher check can never pass |
| A10 | ⚪ | Graph client | `source/SecKey.Graph/GraphHttpClient.cs` | Absolute URLs bypass the `graph.microsoft.com` host check on non-paged calls |
| A11 | ⚪ | WPF app | `source/SecKey.Core/Services/SystemAuditService.cs` (`FixIssue`) | Elevated `cmd.exe /c <string>` executor; replace with typed actions |
| A12 | ⚪ | Repo hygiene | `archive/` | Same `Invoke-Expression` / unverified-download patterns; not shipped, but still cloneable |

### Implementation status

The original findings describe the reviewed baseline. Remediation is implemented for A1–A12. The .NET suite passes (116 tests), changed PowerShell scripts parse, and SSH key generation was verified end-to-end on OpenSSH for Windows 9.5p2: the correct passphrase works and an incorrect one is rejected. Starting with v1.0.6, releases are signed with the self-signed `CN=PlatypusTools` certificate; clients must trust the published `SecKey-CodeSigning.cer` for in-app updates (see `installer/README.txt`). BitLocker behavior still needs an Intune/device integration test.

---

### Task A1 — Remove `Invoke-Expression` from the deployment module 🟠

**Why it matters (ARTEX context):** ARTEX agents read config files and look for any writable path that turns into code execution. `C:\REPO\SecKey` is created with default root ACLs (Authenticated Users: Modify). A low-privilege process can edit `json\seckey.deploy.json`; the next admin who runs `Import-SECKEYDeployment` after `Connect-MgGraph` executes attacker PowerShell holding `Directory.ReadWrite.All`.

**Files and lines**

1. `IntuneApps/Install-SecKeyModule/Source/public/utilities/Import-PAWDeployment.ps1` lines 105–137 (builds `$commandString` by string concatenation, then `Invoke-Expression $command.Value`).
2. `IntuneApps/Install-SecKeyModule/Source/public/utilities/Invoke-PAWDeploymentCleanup.ps1` line 134 (same pattern).
3. `IntuneApps/Install-SecKeyModule/Source/public/Intune/Import-DeviceConfigurationList.ps1` lines 53–60 (regex `\{command\:\(.*\)\}` → `Invoke-expression`).
4. `IntuneApps/Install-SecKeyModule/Source/Install-SecKeyModule.ps1` lines 596–600 (creates `C:\REPO\SecKey` with `New-Item` and no ACL).

**Steps**

*Step 1 – Import-PAWDeployment.ps1 and Invoke-PAWDeploymentCleanup.ps1*

Replace the string-building loop with a splatting hashtable. The pattern to produce:

```powershell
# Allow-list of commands the manifest may call. Add to this list ONLY when a new Import-* function is added to the module.
$allowedCommands = @(
    'Import-Group', 'Import-User', 'Import-AdministrativeUnit', 'Import-ConditionalAccessPolicy',
    'Import-DeviceCompliancePolicy', 'Import-DeviceConfigurationList', 'Import-EndpointSecurityPolicy'
    # <- Populate by listing every function name under public/ that starts with "Import-" (Get-ChildItem public -Recurse -Filter 'Import-*.ps1').
)

foreach ($command in $CommandList) {
    $commandObject = $commandObjectList.Where({ $_.command -eq "Import-$command" })
    if (-not $commandObject) { continue }

    $commandName = [string]$commandObject.command
    if ($allowedCommands -notcontains $commandName) {
        throw "Manifest requested command '$commandName' which is not on the allow-list."
    }

    $splat = @{}
    foreach ($parameter in $commandObject.parameters) {
        $name  = [string]$parameter.psobject.properties.name
        $value = $parameter.psobject.properties.value
        if ($name -notmatch '^[A-Za-z][A-Za-z0-9]{0,63}$') { throw "Illegal parameter name '$name' in manifest." }
        $splat[$name] = $value          # pass values as data, never as code
    }
    $commandTable.Add(($commandName -split '-')[1], @{ Name = $commandName; Splat = $splat })
}

Connect-MgGraph -Scopes ( $commandObjectList.scopeList | Select-Object -Unique )

foreach ($entry in $commandTable.GetEnumerator()) {
    & $entry.Value.Name @($entry.Value.Splat)   # splat; no Invoke-Expression
}
```

> Note for the executing AI: the original code joined array values with `','` inside single quotes. With splatting, pass the array itself (`$splat[$name] = @($value)`) — the called function will receive it as `string[]`.

Apply the identical change to `Invoke-PAWDeploymentCleanup.ps1` (its allow-list contains `Remove-*` functions instead).

*Step 2 – Import-DeviceConfigurationList.ps1*

Replace the generic evaluator with a dispatcher. The only legitimate use in the repo is `Get-LogonRestrictionsXMLString` (see `JSON/DeviceConfiguration/seckey.win10logonRestrictions.json` line 16 and the .NET port at `source/SecKey.Graph/Services/SecKeyManifestDeploymentService.cs` ~line 2028, which already does this correctly).

```powershell
$commandPattern = '\{command:\(([A-Za-z0-9\-]+)(?:\s+([^)]*))?\)\}'
if ($deviceConfigurationPolicyString -match $commandPattern) {
    $fn   = $matches[1]
    $args = $matches[2]
    switch ($fn) {
        'Get-LogonRestrictionsXMLString' {
            # If the original call passed arguments, parse them explicitly here. Do NOT eval $args.
            $commandResults = (Get-LogonRestrictionsXMLString) -replace '^"|"$', ''
        }
        default { throw "Unsupported dynamic command '$fn' in device configuration template." }
    }
    $deviceConfigurationPolicyString = $deviceConfigurationPolicyString -replace [regex]::Escape($matches[0]), $commandResults
    $deviceConfigurationPolicyJSON = $deviceConfigurationPolicyString | ConvertFrom-Json
}
```

*Step 3 – Install-SecKeyModule.ps1 lines 596–600*

After `New-Item -ItemType Directory -Path $ProjectRootPath -Force`, add an explicit ACL that removes inheritance and grants only SYSTEM and Administrators write access:

```powershell
$acl = Get-Acl -Path $ProjectRootPath
$acl.SetAccessRuleProtection($true, $false)   # disable inheritance, drop inherited rules
foreach ($identity in 'NT AUTHORITY\SYSTEM', 'BUILTIN\Administrators') {
    $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
        $identity, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
}
$acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
    'BUILTIN\Users', 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
Set-Acl -Path $ProjectRootPath -AclObject $acl
```

**Verify**

- `pwsh -NoProfile -Command "Select-String -Path 'IntuneApps/Install-SecKeyModule/Source/**/*.ps1' -Pattern 'Invoke-Expression|iex\b' -Recurse"` returns **no results**.
- Parse-check every edited file (ground rule 4).
- Manually read `JSON/seckey.deploy.json`: every `command` value must appear in the new allow-list; every parameter name must match `^[A-Za-z][A-Za-z0-9]{0,63}$`.

**Done when:** no `Invoke-Expression` remains under `IntuneApps/Install-SecKeyModule/Source/`, the folder ACL is explicit, and the manifest still parses.

---

### Task A2 — Stop executing an unpinned remote script as SYSTEM 🟠

**Why:** `RemediationScripts/VSCode-Updater/Remediation.ps1` lines 3–5 download `https://raw.githubusercontent.com/PowerShell/vscode-powershell/master/scripts/Install-VSCode.ps1` (a *branch*, not a commit), patch it at hard-coded line 499, and run it with `powershell.exe -command` as SYSTEM on a schedule. Whoever controls that branch controls your fleet. ARTEX actors specifically target vendor/supply-chain paths (Storm-0940 / ConnectWise).

**Files:** `RemediationScripts/VSCode-Updater/Remediation.ps1` (lines 1–45) and `IntuneApps/Install-VSCode/Source/Install-VSCode.ps1` (lines 361–401).

**Steps**

1. Delete the download-and-patch logic. Replace it with a self-contained installer flow:
   ```powershell
   [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
   $expectedSha = (Invoke-WebRequest 'https://code.visualstudio.com/sha' -UseBasicParsing).Content | ConvertFrom-Json
   $entry = $expectedSha.products | Where-Object { $_.platform.os -eq 'win32-x64' -and $_.build -eq 'stable' } | Select-Object -First 1
   if (-not $entry) { throw 'VS Code SHA manifest did not contain a win32-x64 stable entry.' }

   $dir = Join-Path $env:ProgramData ('SecKey\Downloads\' + [guid]::NewGuid())
   New-Item -ItemType Directory -Path $dir -Force | Out-Null
   # Restrict the staging folder to SYSTEM/Administrators (same ACL snippet as Task A1 Step 3, without the Users rule).
   $installer = Join-Path $dir 'VSCodeSetup-x64.exe'
   Invoke-WebRequest -Uri $entry.url -OutFile $installer -UseBasicParsing

   $actual = (Get-FileHash -Path $installer -Algorithm SHA256).Hash
   if ($actual -ne $entry.sha256hash) { throw "SHA-256 mismatch for VS Code installer." }

   $sig = Get-AuthenticodeSignature -FilePath $installer
   if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notlike '*O=Microsoft Corporation*') {
       throw "VS Code installer is not validly signed by Microsoft Corporation."
   }

   Start-Process -FilePath $installer -ArgumentList '/VERYSILENT','/NORESTART','/MERGETASKS=!runcode' -Wait
   Remove-Item -Path $dir -Recurse -Force
   ```
2. Apply the same structure in `Install-VSCode.ps1` (keep the surrounding Intune logging/detection-tag code intact; only replace lines 361–401).
3. Remove the `$LineNumber=499` splice logic entirely.

**Verify:** Parse-check both files. Confirm `Select-String -Pattern 'raw.githubusercontent.com' -Path RemediationScripts/VSCode-Updater/*.ps1, IntuneApps/Install-VSCode/Source/*.ps1` returns nothing.

**Done when:** no remote *script* is downloaded; the installer binary is hash- **and** signature-checked before execution; staging dir is not `%TEMP%`.

---

### Task A3 — Pin PowerShell modules; remove the SYSTEM auto-update task 🟡

**Files:** `IntuneApps/Install-PowerShellModules/Source/Install-PowerShellModules.ps1` lines 795, 808, 926, 977–1003; `IntuneApps/Install-SecKeyModule/Source/Install-SecKeyModule.ps1` lines 384, 397, 493–494, 544–548.

**Implemented:** Gallery packages now use exact reviewed versions (`Microsoft.Graph.Intune` 6.1907.1.0, `WindowsAutoPilotIntune` 5.7, PIM 2.0.0.1762, Graph modules 2.42.0, `PackageManagement` 1.4.8.1, and NuGet provider 2.8.5.208). Retired AzureAD/MSOnline names remain supported only when already installed locally; the installer will not download an unpinned version of them. The weekly SYSTEM updater is removed on install, and PSGallery's prior trust policy is restored in `finally`.

**Verify:** parse-check both scripts; confirm all active `Install-Module` calls specify `-RequiredVersion`, and there is no scheduled `Update-Module -Force` action.

**Done when:** no unpinned module installation or persistent machine-wide repository trust remains, while preinstalled legacy modules still load.

---

### Task A4 — Verify the Bicep binary 🟡

**File:** `IntuneApps/Install-BicepPSModule/Source/Install-BicepPSModule.ps1` lines 119–123.

**Implemented:** Bicep 0.49.2 is fetched from its versioned GitHub release URL and checked against the pinned SHA-256 digest before replacing the executable. System installs use `$env:ProgramFiles\Bicep` and the machine PATH; `-userInstall` preserves the prior per-user `.bicep` behavior and updates only that user's PATH.

**Verify:** parse-check; confirm no `latest/download` URL remains and that a digest mismatch throws before replacing `bicep.exe`.

---

### Task A5 — Make the Security Vault master password meaningful 🟡

**File:** `source/SecKey.App/ViewModels/SecurityVaultViewModel.cs` lines 205–233 (`UnlockVault`) and 262–266 (`ComputeHash`). Storage helper: `source/SecKey.App/Services/NativeSecurityPortService.cs` lines ~76–84 (DPAPI `CurrentUser`).

**Problem:** `vault.master.hash` is `SHA256(password)` with no salt; the vault contents are protected by DPAPI only, so the password adds nothing and is itself crackable offline.

**Implemented:** The v2 verifier uses PBKDF2-SHA256 with a random salt and 600,000 iterations. Separate derived subkeys are used for the verifier HMAC and the AES-256-GCM vault key, so the verifier file does not reveal the encryption key. The complete vault JSON is encrypted with a fresh nonce and authenticated metadata; per-secret DPAPI protection remains as defense in depth. Existing SHA-256 verifiers and legacy DPAPI JSON are migrated after successful unlock. If the verifier is missing while vault data exists, unlock is refused.

**Verify:** run the focused vault tests and the .NET suite; confirm legacy JSON migrates, wrong keys fail authentication, metadata is absent from the encrypted file, and repeated saves produce different ciphertext.

---

### Task A6 — Stop leaking the BitLocker PIN 🟡

**Files:** `IntuneApps/Install-SetBDEPinTool/Source/Install-SetBDEPinTool.ps1` lines 873–876; `UserInteract-EnterBitlockerPin.ps1` lines 492, 507; `BackgroundWatcher-ImplementUserPin.ps1` lines 39, 129, 195–198.

**Problem:** A static AES key is written to `C:\Program Files\MCS\BitlockerScripts\AES.key` (readable by Users). The user-entered PIN is encrypted with it and stored in `HKCU`, so any user-context process can decrypt the pre-boot PIN. On failure the script exits without cleanup.

**Implemented:** The prompt encrypts the PIN with a SYSTEM-private RSA key and stores only ciphertext in HKCU; the private-key file ACL grants access only to SYSTEM and Administrators. Existing AES-key values remain readable only by the SYSTEM worker during in-flight upgrades. The worker keeps the encrypted value and task available when BitLocker setup fails, and removes encrypted handoff/key files after success.

**Verify:** parse-check all three scripts and run the RSA-OAEP encrypt/decrypt round-trip; validate retries and cleanup on a managed test device before broad deployment.

---

### Task A7 — Keep secrets off process command lines; validate SSH key path ⚪

**Files:** `source/SecKey.Core/Services/SystemAuditService.cs` lines ~1340–1350 (`ResetUserPassword`), `source/SecKey.App/ViewModels/SshKeyManagerViewModel.cs` lines 40–60 (`GenerateKey`).

**Steps**

1. `ResetUserPassword`: do not put the password in a process argument. The elevated helper receives it over a uniquely named, ACL-restricted named pipe and calls `NetUserSetInfo` directly. Keep username-only `net.exe` actions on `ArgumentList` and resolve `net.exe` from the Windows system directory.
2. `SshKeyManagerViewModel.GenerateKey`:
   - Validate `KeyName` with `^[A-Za-z0-9_.\-]{1,64}$` and reject anything containing `..`. Show "Key name may only contain letters, digits, `.`, `_`, `-`." on failure.
   - Resolve `ssh-keygen` to an absolute path under `%WINDIR%\System32\OpenSSH`; if it does not exist, show an error instead of falling back to `PATH`.
   - Use `psi.ArgumentList.Add(...)` for each argument instead of the interpolated `Arguments` string.
   - Supply passphrases through `SSH_ASKPASS` using a random, current-user-only named pipe; never pass them in arguments or ordinary redirected stdin. Confirm the generated public key by deriving it from the private key with the same secure prompt path.

**Tests:** `SshKeyNameValidatorTests` covers invalid traversal/separator/space names and valid names. Verify SSH key generation with correct and incorrect passphrases on the supported Windows OpenSSH client.

---

### Task A8 — CSPRNG break-glass passwords ⚪

**Files:** `IntuneApps/Install-SecKeyModule/Source/private/AzureAD/New-Password.ps1` lines 50–52; `public/AzureAD/Set-AADUser.ps1` lines 25–31.

**Steps**

1. Replace `Get-Random`-based selection with cryptographic random bytes and rejection sampling for unbiased indexes; shuffle with Fisher-Yates driven by the same RNG. Keep compatibility with Windows PowerShell 5.1, which does not provide `RandomNumberGenerator.GetInt32`.
2. In `Set-AADUser.ps1`, set `PasswordProfile = @{ Password = $TempPwd; ForceChangePasswordNextSignIn = $true }`.
3. Mirror the behaviour of `source/SecKey.Core/Utilities/PasswordGenerator.cs` (already correct) for length and character classes.

---

### Task A9 — Sign the release artefacts ⚪

**Files:** `source/installer/build-msi.ps1`, `source/installer/publish-release-asset.ps1`; updater check at `source/SecKey.App/Services/AppUpdateService.cs` lines ~120–130.

**Steps**

1. Add parameters `-SigningCertificateThumbprint` (or `-TrustedSigningAccount`/`-CertificateProfile` for Azure Trusted Signing) to `build-msi.ps1`.
2. Before `wix build`, sign `SecKey.App.exe` (`signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /sha1 <thumbprint> <exe>`). After `wix build`, sign the `.msi` the same way. Fail the build if signing was requested and fails.
3. In `AppUpdateService`, strengthen the publisher check to compare the Authenticode-valid signer's **issuer and subject** with the installed app's publisher identity. Keep the existing `Status == Valid` check and allow an explicit issuer/subject override for planned certificate rotation.
4. Update `source/tracked-docs/RUNTIME-VALIDATION-MATRIX.md` with the certificate-store and timestamping requirements.

---

### Task A10 — Enforce the Graph host on every request ⚪

**File:** `source/SecKey.Graph/GraphHttpClient.cs` — `MakeUrl` (~line 60) and `IsGraphUrl` (~line 128).

**Problem:** `PagedAsync` validates the host before attaching the bearer token, but `GetAsync/PostAsync/PatchAsync/PutAsync/DeleteAsync` accept any absolute URL via `MakeUrl` and would send the token to it.

**Steps**

1. Change `MakeUrl` to:
   ```csharp
   private static string MakeUrl(string relative, bool beta)
   {
       if (relative.StartsWith("http", StringComparison.OrdinalIgnoreCase))
       {
           if (!IsGraphUrl(relative))
               throw new SecKeyException("Refusing to call a URL outside graph.microsoft.com.", requestUri: relative);
           return relative;
       }
       return (beta ? BaseBeta : BaseV1) + relative.TrimStart('/');
   }
   ```
2. Add a test in `source/SecKey.Tests/GraphHttpClientTests.cs` (create it): `GetAsync("https://evil.example/x")` throws `SecKeyException` before any HTTP call (use a fake `HttpMessageHandler` that fails the test if invoked).

---

### Task A11 — Replace the generic elevated command runner ⚪

**File:** `source/SecKey.Core/Services/SystemAuditService.cs` — `FixIssue` (~line 1395) and every `FixAction = "..."` assignment (lines 186, 418, 651, 662, 673).

**Problem:** `cmd.exe /c {item.FixAction}` with `Verb = "runas"`. Today the strings are constants, but `AuditItem.FixAction` is a public settable string, so any future code path that populates it from audit output becomes elevated command injection.

**Steps**

1. Add a typed `AuditFixAction` enum and change `AuditItem.FixAction` from `string` to that enum.
2. In `FixIssue`, `switch` on the enum and start each tool directly with `ArgumentList` (e.g. `netsh` with `advfirewall`,`set`,`allprofiles`,`state`,`on`). Remove `cmd.exe`.
3. Fix compile errors in the ViewModel/XAML that displayed `FixAction` (show a friendly label from the enum).

---

### Task A12 — Quarantine `archive/` ⚪

The `archive/SecKey-PowerShell` and `archive/newPaw/PAWCSM` trees contain the same `Invoke-Expression` and unverified download patterns. They are not shipped in the MSI, but anyone cloning the repo can run them.

**Implemented:** `archive/README.md` warns that these scripts are unsupported and unsafe to run; `.gitattributes` excludes `archive/**` from `git archive`. The MSI stages only the explicit `JSON`, `IntuneApps`, and `RemediationScripts` directories, so archive content remains excluded.

---

## Follow-ups discovered during remediation

_(The executing AI appends items here instead of fixing them in-scope.)_

- 

---

# Part B — Capabilities to add for detecting and remediating agentic-AI attacks

**What already exists** (see `source/tracked-docs/AI-AGENT-DEFENSE.md`): Traffic Analyzer (offline log scoring), Exposure Scanner (secrets + ARTEX host artefacts), Defense Templates (AFD/AppGW WAF, APIM, ModSecurity, Sentinel ARM), 15 hunting queries + historical IOCs, evidence-first Containment Playbook, read-only Entra/Intune posture checks, and a Guidance catalog.

Every item below is a **gap** relative to that. Each row names the existing component it extends, the effort (S/M/L), and the source that justifies it. Items marked **⭐** are the highest-value additions based on the ARTEX blog's own "mitigations that matter most" section (close exposure, slow bursts, protect secrets, contain automatically).

## B.1 Hunting queries to add (`AgentDefenseCatalog.HuntingQueries`)

| # | Query | Platform / table | Why | Effort |
|---|-------|------------------|-----|--------|
| H1 ⭐ | Script files written to web folders by **web or database** processes (MySQL `general_log_file` → JSP shell trick) | Defender XDR `DeviceFileEvents` | Verbatim from the ARTEX blog; current catalog has only "web server spawns shell" | S |
| H2 ⭐ | Commands referencing **≥3 kinds** of secret files in 10 min (process command-line based) | Defender XDR `DeviceProcessEvents` | Verbatim from the blog; current query is file-event based only | S |
| H3 ⭐ | SPN sign-ins for ≥3 apps from one IP with failures **and** successes, or ARTEX UA | Defender XDR `EntraIdSpnSignInEvents` | Blog query; current catalog has only the Sentinel `AADServicePrincipalSignInLogs` variant | S |
| H4 | Machine-speed web bursts: union of `W3CIISLog`, `AppServiceHTTPLogs`, `AGWAccessLogs` with ≥100 paths & ≥50 4xx per minute | Sentinel | Blog query; current catalog covers AppGW only | S |
| H5 | **LLM-generated script fingerprints** in PowerShell ScriptBlock 4104 / `ProcessCommandLine`: `===[...]===` banners, `# Step N:` reasoning comments, ≥40 distinct Base64 payloads per session, non-English comments | Defender XDR `DeviceEvents` (PowerShellCommand), Sentinel `Event` 4104 | Unit 42 "AI fingerprints" | M |
| H6 | **Webhook/OAST egress** from servers: `webhook.site`, `*.oast.*`, `interact.sh`, `requestbin`, `pipedream`, `ngrok` | `DeviceNetworkEvents`, `CommonSecurityLog`, Azure Firewall | ARTEX used 491 rotating webhook.site URLs (GTIG) | S |
| H7 | **LLM API egress** from servers/non-browser processes: `api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`, `openrouter.ai`, `api.deepseek.com`, `*.openai.azure.com` from unexpected hosts; CLIProxyAPI / New-API gateway ports | `DeviceNetworkEvents`, firewall logs | FBI PSA 261205 asks for LLM-gateway evidence | S |
| H8 | **Adaptive retry on Graph**: same `RequestUri` 400/404 → 2xx from same `AppId`+`IPAddress` within 120 s, ≥3 times | Sentinel `MicrosoftGraphActivityLogs` | Nov 5 blog (ARM variant exists; Graph variant missing) | S |
| H9 | **Cloud permission probing**: blob write-then-delete < 1 s, ARM `deployments/validate` sweeps, VM **Run Command** by a service principal | `CloudStorageAggregatedEvents`, `CloudAuditEvents`, `AzureActivity` | Nov 5 blog, Unit 42 | M |
| H10 | **Kudu/SCM and App Service basic-auth** usage by SPs or from new IPs | `AzureActivity`, `AppServiceConsoleLogs`, `AppServicePlatformLogs` | Blog: ARTEX ran commands via Kudu | S |
| H11 | **Device-code flow** anomalies and authentication-transfer sign-ins | `SigninLogs` (`AuthenticationProtocol == "deviceCode"`) | Dec 11 blog & Defender XDR alert | S |
| H12 | **Self-assigned roles / app role grants by an SP to itself** (`InitiatedBy.app.servicePrincipalId == TargetResources[0].id`) | `AuditLogs` | Storm-0940 app self-assigned Global Admin | S |
| H13 | **Notification/email API abuse**: >N `sendMail` or Graph `/users/*/sendMail` by one app in 10 min | `MicrosoftGraphActivityLogs`, `EmailEvents` | GTIG: ARTEX emailed 1,300+ users | S |
| H14 | **Kerberoast → DCSync chain** correlation within 1 h on one host | `IdentityDirectoryEvents`, `IdentityQueryEvents` | Blog MDI alert list | M |
| H15 | **Honey service principal** sign-in attempts (any 7000215/7000222/0 against a decoy AppId) | `AADServicePrincipalSignInLogs` | Blog: honeytokens give attribution-quality signal | S (pairs with B.6) |
| H16 | **AI agent inventory & runtime protection events**: `AgentsInfo` lifecycle, `BehaviorInfo` prompt-injection audits/blocks | Defender XDR | Microsoft Learn (Defender for AI agents) | S |
| H17 | **Burst cadence detector**: median inter-request gap < 2 s with > 50 requests from one `ClientIP`/`AppId` (agent: 1.4 s vs human 23.9 s) | Any web/Graph log via `prev()`/`row_window_session` | Unit 42 timing data; the blog says cadence is the durable signal | M |
| H18 | **IIS machine-key / ViewState abuse** after CVE-2026-142748: `w3wp.exe` spawning + new `web.config` machineKey writes | `DeviceFileEvents`, `DeviceProcessEvents` | Dec 11 blog ("rotate machine keys") | S |

Also extend `HistoricalIocs` with: `artex-auth-pentest` UA (FBI), Storm-3358 infrastructure (`199.19.95.66-68`, `91.92.240.238`, `85.11.168.45`, `178.16.54.129`, `31.77.229.35`, `85.11.167.52`), VPN IPs `187.15.88.186 / 187.15.90.217 / 187.15.89.186`, Unit 42 C2 `204.194.54.240`, `artex-probe-*` filenames, `ArtexProbe` account substring, OpenCode ClickFix extension id `kklpcoclpjjfiboodbmcpogicnanoopp` and task `PDFViewerMaintenance`. Keep the existing "investigation only" caveat.

## B.2 Posture checks to add (`AgentDefensePostureService`)

| # | Check | Graph endpoint | Pass criteria | Effort |
|---|-------|----------------|---------------|--------|
| P1 ⭐ | **Device-code flow blocked** by CA | `identity/conditionalAccess/policies` (`authenticationFlows.transferMethods`) | An enabled policy blocks `deviceCodeFlow` and `authenticationTransfer` for all users (break-glass excluded) | S |
| P2 ⭐ | **Token protection** and **CAE** enabled | CA `sessionControls.secureSignInSession`, `continuousAccessEvaluation` | At least one enabled policy for admins | S |
| P3 ⭐ | **Workload-identity CA** exists *and* uses a named-location allow-list | CA with `clientApplications.includeServicePrincipals` | Enabled (not report-only) for all SPs with location condition | S (partially present; add location + enabled state) |
| P4 ⭐ | **Agent identities** inventory and CA coverage (Entra Agent ID) | `beta/servicePrincipals?$filter=servicePrincipalType eq 'Agent'` (or agent blueprint endpoints as they GA), CA `agentIdentities` condition | Every agent identity has sponsor/owner, no standing high-privilege roles, covered by an agent CA policy | M |
| P5 | **PIM**: permanent vs eligible assignments for privileged roles | `roleManagement/directory/roleAssignmentScheduleInstances`, `roleEligibilityScheduleInstances` | Zero permanent (non-break-glass) Global Admins; all others eligible | M |
| P6 | **Break-glass accounts**: exist, excluded from every CA policy, have FIDO2 registered, no licences/mailbox, sign-in alert exists | `users`, `authentication/fido2Methods`, CA exclusions | All true | M |
| P7 | **Multi-tenant apps with credentials** and **unused apps** (no SP sign-in in 90 d) holding high privilege | `applications` (`signInAudience`), `reports/servicePrincipalSignInActivities` | None, or all reviewed | M |
| P8 | **Federated identity credentials** with wildcard/over-broad `subject` or untrusted `issuer` | `applications/{id}/federatedIdentityCredentials` | No `*` subjects; issuers on an allow-list | S |
| P9 | **AppRoleAssignment.ReadWrite.All / RoleManagement.ReadWrite.Directory / Application.ReadWrite.All** granted to any non-Microsoft SP | existing `appRoleAssignedTo` logic | Flag each; these are the self-escalation primitives | S (extend `DangerousGraphAppRoles`) |
| P10 | **Intune Multi Admin Approval** enabled for scripts, apps, wipes | `deviceManagement/operationApprovalPolicies` (beta) | Policies exist for all three categories | S |
| P11 | **Intune settings present**: ASR incl. *Block Webshell creation for Servers*, Credential Guard, LSASS protection, NTLM restrictions, PowerShell ScriptBlock logging + 4688 command-line auditing, WSL control, Defender network protection, tamper protection, **MDE AI-agent runtime protection** (`AiAgentProtection`, `AiAgentNetworkInspection` ≥ Audit) | `deviceManagement/configurationPolicies` + `settings` expansion | Each setting found in an assigned policy | M |
| P12 | **Password protection on-prem** mode = Enforced and smart-lockout threshold ≤ 10 | `groupSettings` (`BannedPasswordCheckOnPremisesMode`, `LockoutThreshold`) | Both true | S (extend existing check) |
| P13 | **Authentication methods policy**: FIDO2/passkeys enabled, SMS/voice disabled for admins, Temporary Access Pass configured | `policies/authenticationMethodsPolicy` | Pass | S |
| P14 | **Named locations** contain the ARTEX IOC IPs as a *blocked* location and are referenced by both a user and a workload-identity CA policy | `identity/conditionalAccess/namedLocations` | Pass | S |
| P15 | **Cross-tenant / GDAP** (MSP) relationships review | `tenantRelationships/delegatedAdminRelationships` | List with privilege summary; manual status | S |
| P16 | **Entra diagnostic settings** via ARM when an ARM token is available (`Microsoft.AADIAM/diagnosticSettings`) — currently manual | ARM | SignInLogs, AuditLogs, ServicePrincipalSignInLogs, MicrosoftGraphActivityLogs enabled | M (needs ARM token support, see B.8) |

Add an **"ARTEX Readiness Score"** roll-up (0–100, weighted by the blog's four mitigation pillars) to the posture tab, exportable as Markdown/JSON for change tickets.

## B.3 Deployable manifests to add (`JSON/` + `SecKeyManifestDeploymentService`)

All new policies ship **report-only / audit mode / disabled** by default, matching the existing convention.

| # | Artefact | Folder | Notes | Effort |
|---|----------|--------|-------|--------|
| D1 ⭐ | CA: **Block device-code flow & authentication transfer** (all users, break-glass excluded) | `JSON/ConditionalAccessPolicy` | Dec 11 blog | S |
| D2 ⭐ | CA: **Workload identities — block outside named locations** + **block ARTEX IOC named location** | `JSON/ConditionalAccessPolicy`, new `JSON/NamedLocations` | Requires Workload ID Premium; report-only first | S |
| D3 ⭐ | CA: **Agent identities — block all except approved** (custom security attribute `AgentApprovalStatus`) + **Agent users** policy | `JSON/ConditionalAccessPolicy` | Microsoft Learn CA for agents | M |
| D4 | CA: **Token protection + CAE strict** for admins; **sign-in/user risk** policies (medium/high) | `JSON/ConditionalAccessPolicy` | Blog "secure accounts and sign-ins" | S |
| D5 ⭐ | **App management policy** (tenant default): block new password credentials, max secret lifetime 180 d, cert lifetime 1 y | new `JSON/AppManagementPolicy` → `policies/defaultAppManagementPolicy` | Blog "protect application secrets" | S |
| D6 | **Authorization policy** hardening: users cannot register apps, consent restricted to verified publishers + low-impact scopes, admin consent workflow enabled | `policies/authorizationPolicy`, `policies/adminConsentRequestPolicy` | Blog | S |
| D7 | **Password protection**: custom banned list seeded with org terms; on-prem mode Enforced | `groupSettings` | Blog (151k failures / 2,900 per min) | S |
| D8 ⭐ | Settings catalog: **MDE AI-agent runtime protection** (`AiAgentProtection=Audit`, `AiAgentNetworkInspection=Audit`), rollout ring → Block | `JSON/DeviceSettingsCatalog` | Microsoft Learn (needs Win11 24H2+, platform 4.18.26090.9+) | S |
| D9 | Settings catalog / Endpoint security: **ASR full set incl. "Block Webshell creation for Servers"**, Credential Guard, LSASS PPL, NTLM audit→restrict, **WSL** restrictions, PowerShell ScriptBlock + Module logging, **process creation command-line auditing**, Defender network protection, tamper protection, cloud block level High | `JSON/EndpointSecurity`, `JSON/DeviceSettingsCatalog` | Blog "protect web servers"; needed for H5 to have data | M |
| D10 | **App Control for Business / AppLocker** supplemental policy: deny unsigned binaries matching offensive tool names (`nmap`, `sqlmap`, `nuclei`, `nikto`, `gobuster`, `ffuf`, `hydra`, `medusa`, `ncrack`, `hashcat`, `john`, `msfconsole`, `nc`/`ncat`) and deny execution from `%TEMP%`/`%APPDATA%` for `python.exe`/`node.exe` on non-developer rings | `JSON/EndpointSecurity` | Inference from the blog's tool list (not an explicit MS recommendation); audit mode | M |
| D11 | **Defender indicators** (via Graph `security/tiIndicators` or MDE API): block `webhook.site` and OAST domains; block ARTEX IOC IPs; **alert** on LLM API endpoints from server device groups | new `JSON/Indicators` | Blog "restrict outbound connections from web servers" | M |
| D12 | **Firewall egress baseline for servers** (Windows Firewall CSP): default-deny outbound with allow-list for update/Defender/Entra endpoints | `JSON/EndpointSecurity` | Blog | M |
| D13 | **Sentinel analytics rules** for every new H-query above (extend `SentinelAnalyticsRulesTemplate`), plus a **Sentinel Deception / HoneyTokens** solution deployment template | Defense Templates tab | Blog recommends Sentinel Deception | S |
| D14 | **Intune Multi Admin Approval** policies (apps, scripts, wipe) | new `JSON/OperationApproval` | Guidance already links MAA; now deploy it | S |
| D15 | **Windows LAPS** policy (if not already in `JSON/EndpointSecurity`) + **Protected Users** guidance | `JSON/EndpointSecurity` | Blog | S |

## B.4 Traffic Analyzer additions (`AgentTrafficAnalyzer`)

| # | Signal | Weight / tier | Source |
|---|--------|---------------|--------|
| T1 | `artex-auth-pentest` UA; UA containing `authorized`, `pentest`, `security-scan`, `bugbounty` | hint only | FBI PSA |
| T2 | **Cadence**: median inter-request gap < 2 s over ≥ 30 requests; coefficient of variation very low (machine timing) | behavioural, mid weight | Unit 42 (1.4 s vs 23.9 s) |
| T3 | **Stage progression** within one session: discovery → exploit probe → auth endpoint → admin path inside 10 min | behavioural, high weight | Blog "moves to next stage at machine speed" |
| T4 | **Self-correction**: same path 4xx → 2xx within 120 s after parameter/encoding change | behavioural | Nov 5 blog |
| T5 | `webhook.site`/OAST hostnames in `Referer`, query strings or POST bodies (when logs include them) | high confidence | GTIG |
| T6 | JS-challenge fail → retry with new UA from same IP (needs AFD/WAF challenge logs) | behavioural | AFD JS challenge docs |
| T7 | `Sec-CH-UA` / client hints inconsistent with UA family | hint only | existing `SecFetchMode` approach |
| T8 | Support **Microsoft Graph activity log** and **Entra sign-in log** CSV/JSON exports as input, scoring by `AppId`/`ServicePrincipalId` instead of IP | new parser | Blog: Graph recon is a core ARTEX capability |
| T9 | Support **Defender XDR advanced-hunting CSV export** of `DeviceNetworkEvents` to score hosts by outbound burst behaviour | new parser | — |

## B.5 Exposure Scanner additions (`ExposureScanner`)

- New secret rules: Azure CLI token cache (`msal_token_cache.bin`, `accessTokens.json`, `azureProfile.json`), `~/.kube/config` bearer tokens, `.npmrc` `_authToken`, `.pypirc`, Docker `config.json` auths, Terraform state with secrets, IIS `machineKey` in `web.config` (Dec 11 blog), `.git-credentials`, Jupyter tokens, **MCP server configs** (`.mcp.json`, `claude_desktop_config.json`, `mcp.json`, `.cursor/mcp.json`) containing API keys or `command` entries that run arbitrary binaries, `.env` files inside web roots (`wwwroot`, `inetpub`, `htdocs`).
- New ARTEX/agent host artefact rules: `artex-probe-*` files, local accounts containing `ArtexProbe`, `scan.sh`/`scan2.sh` siblings written seconds apart, incrementing short-named web shells (`cl1217.jsp`, `f1219a.jsp` pattern: `^[a-z]{1,2}\d{3,4}[a-z]?\.(jsp|aspx|php)$`), `PDFViewerMaintenance` scheduled task XML, Chrome extension folder `kklpcoclpjjfiboodbmcpogicnanoopp`, OpenCode/Claude Code/Codex/Cursor agent runtimes installed under user profiles on servers.
- **Local host sweep mode** (not just a folder): enumerate scheduled tasks (`Update-Module -Force`, `UPDATE-PSMODULES`, unsigned script actions), services with unquoted paths (reuse `Fix-ServicePaths` logic), PowerShell 4104 logs for H5 fingerprints, outbound connections to LLM/OAST endpoints (`Get-NetTCPConnection` + DNS cache), installed Python/Node agent frameworks, WSL distros with offensive tooling. Output as findings in the same grid.

## B.6 Deception / honeytoken module (new tab)

The blog says honeypots, tarpits and fake wins "produced high-confidence, attribution-quality signal". SecKey can create and monitor them:

| # | Capability | How |
|---|------------|-----|
| X1 ⭐ | **Decoy app registration + secret** ("honey SP"): zero permissions, descriptive name (`Legacy-Backup-Connector`), secret written to a file the operator plants in a repo/share; SecKey records the AppId and generates a Sentinel rule (H15) + a CA block for it | Graph `applications` + `addPassword` (requires `Application.ReadWrite.All`; requires approval dialog) |
| X2 | **Honey user** with alert on any sign-in attempt (never excluded from CA, no licences) | Graph `users` + Sentinel rule |
| X3 | **Honey Key Vault secret names** list and Defender for Key Vault alert guidance (`Suspicious secret listing`) | guidance + Sentinel rule template |
| X4 | **Honey paths & fake-win pages** generator: static HTML "admin" page that returns a fake success token; WAF template already redirects honey paths — add the decoy content and a canary token that the Traffic Analyzer recognises | extends Defense Templates |
| X5 | **Canary secrets for prompt-injection tests**: generate harmless canary URLs/keys to plant in content your own AI agents read; alert if fetched | MITRE ATLAS canary-action guidance |
| X6 | **Tarpit** snippets for APIM/ModSecurity (slow responses for scored sessions ≥ tier 3) | extends Defense Templates |

## B.7 Containment & response additions (`AgentDefenseResponseGenerator`)

| # | Addition | Notes |
|---|----------|-------|
| R1 ⭐ | **Remove role assignments and app-role grants** that the compromised SP/user added (query `AuditLogs` for `InitiatedBy` = actor in the lookback window, list them, remove with `-Execute`) | Blog: SP self-assigned Global Admin |
| R2 ⭐ | **Device isolation** via MDE API (`machines/{id}/isolate`) and **AV scan** for hosts named in evidence; needs `Machine.Isolate` scope | Blog: enable attack disruption; FBI: automated containment |
| R3 | **User containment**: disable, `revokeSignInSessions`, reset password with TAP, remove MFA methods added in window, remove consent grants (`oauth2PermissionGrants`) | Dec 11 DART guidance |
| R4 | **Key Vault rotation checklist** generator: list vaults the SP had RBAC on (needs ARM) and emit `az keyvault secret set` placeholders | Blog "rotate everything the identity could read" |
| R5 | **IIS machine-key rotation** script and ViewState validation reset for internet-facing IIS | Dec 11 blog |
| R6 | **Re-entry hunt pack**: after containment, schedule (or export) queries for new credentials, role grants, consents, VMs, Run Commands, federated credentials for the next 14 days | Blog: ARTEX regained access three times |
| R7 | **GDAP/Partner Center review** steps for MSP tenants, and customer-notification template | AI-AGENT-DEFENSE containment principles |
| R8 | **Pre-approved trigger matrix** editor: operator defines trigger → action pairs (e.g., 7000215-then-success on any app → disable SP) and SecKey emits the matching Sentinel automation rule + Logic App ARM template | Blog: "pre-approve automated actions" |
| R9 | Export the whole playbook as a **Defender XDR custom detection + response action** JSON where supported | — |

## B.8 Harden SecKey itself as a Graph client (so it is neither mistaken for ARTEX nor usable as ARTEX)

| # | Change | File |
|---|--------|------|
| S1 ⭐ | Send a stable descriptive `User-Agent: SecKey/<version> (+https://github.com/AresX0/SecKey)` and a `client-request-id` GUID on every Graph call; log them locally so SOC can separate SecKey traffic from attacker traffic | `GraphHttpClient.BuildAsync` |
| S2 ⭐ | **Honour 429/503 `Retry-After`** with exponential back-off and **never retry 400s automatically** (tight 400→200 retry is the ARTEX signature) | `GraphHttpClient.SendJsonAsync` |
| S3 ⭐ | **Tamper-evident local audit log** (JSONL, SHA-256 hash chain) of every write SecKey performs: method, URL, actor UPN/AppId, tenant, correlation id, result. Optional forward to a Log Analytics DCR | new `SecKey.Core/Logging/WriteAuditLog.cs` |
| S4 | **Blast-radius pre-flight** before *Apply Full* / *Undo Full*: show counts of CA policies, roles, users, groups that will change; require typing the tenant name; require PIM-activated role (check `roleAssignmentScheduleInstances` for the signed-in user) | `InfrastructureViewModel` |
| S5 | **Refuse client-credential mode with a secret from an environment variable** unless `--allow-secret` is passed; prefer certificate (`WithCertificate`) or federated/managed identity; warn in UI when app-only mode is used | `MsalTokenProvider`, `Program.cs` |
| S6 | **Scope minimisation**: request the smallest delegated scope set per tab (posture = read-only scopes; deployment = write scopes) using incremental consent, instead of one union | `AuthOptions`, `ServiceCollectionExtensions` |
| S7 | **ARM token support** (`https://management.azure.com/.default`) so P16, R4 and Defender-for-Cloud plan checks can be read-only automated | `MsalTokenProvider` |
| S8 | Document the SecKey app ID, expected egress, UA string and scopes in a customer-facing "Allow-list SecKey" page so workload-identity CA can be tightened without breaking it | `source/docs/` |
| S9 | **Signed releases + SBOM** (`dotnet sbom-tool`), `dotnet list package --vulnerable` in CI, NuGet lock files | installer / CI |

## B.9 Sources

- Microsoft Threat Intelligence — *What defenders need to know about ARTEX* (2026-11-25): https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/
- Microsoft — *Storm-0940 uses ARTEX … ConnectWise supply chain compromise* (2026-10-21): https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/
- Microsoft — *Threat actors use agentic AI tooling to find and abuse exposed secrets* (2026-11-05): https://www.microsoft.com/en-us/security/blog/2026/11/05/threat-actors-use-agentic-ai-tooling-to-find-and-abuse-exposed-secrets/
- Microsoft — *ARTEX abuse expands as cybercriminals target financial sector* (2026-11-06): https://www.microsoft.com/en-us/security/blog/2026/11/06/artex-abuse-expands-as-cybercriminals-target-financial-sector/
- Microsoft — *ClickFix campaign targets crypto users with AI coding agent* (2026-12-08): https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/
- Microsoft — *Beyond patching: protecting your business against AI-enabled attacks like ARTEX* (2026-12-11): https://www.microsoft.com/en-us/security/blog/2026/12/11/beyond-patching-protecting-your-business-against-ai-enabled-attacks-like-artex/
- Microsoft — *Taxonomy of failure modes in AI agents* (2025-04-24): https://www.microsoft.com/en-us/security/blog/2025/04/24/new-whitepaper-outlines-the-taxonomy-of-failure-modes-in-ai-agents/
- Microsoft Learn — Conditional Access for agents: https://learn.microsoft.com/en-us/entra/identity/conditional-access/agent-id ; autonomous-agent policy: https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-autonomous-agents ; Agent ID best practices: https://learn.microsoft.com/en-us/entra/agent-id/best-practices-agent-id ; Agent ID governance: https://learn.microsoft.com/en-us/entra/id-governance/agent-id-governance-overview
- Microsoft Learn — Defender AI-agent inventory: https://learn.microsoft.com/en-us/defender-xdr/security-for-ai/ai-agent-inventory ; real-time protection: https://learn.microsoft.com/en-us/defender-xdr/security-for-ai/ai-agent-real-time-protection ; MDE local agent runtime protection: https://learn.microsoft.com/en-us/defender-endpoint/configure-ai-agent-runtime-protection
- Microsoft — Sentinel Deception / HoneyTokens: https://github.com/Azure/Azure-Sentinel/tree/master/Solutions/HoneyTokens
- Google Threat Intelligence Group — *ARTEX and Friends: Enter Agentic Offensive Frameworks* (2026-10-30): https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks ; *Agentic threat activity crosses a significant threshold* (2026-11-16): https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold
- Palo Alto Unit 42 — *Recent Trends and Tactics of Agentic AI Attacks* (2026-11-24): https://unit42.paloaltonetworks.com/autonomous-ai-agent-threat-campaigns/
- Anthropic — *Disrupting the first reported AI-orchestrated cyber espionage campaign* (GTG-1002, 2025-11): https://www.anthropic.com/news/disrupting-AI-espionage
- FBI IC3 PSA 261205 (agentic AI intrusions): https://www.ic3.gov/PSA/2026/PSA261205
- CISA / NSA / ASD-ACSC / NCSC — *Careful Adoption of Agentic AI Services* (2026-05-01): https://www.cisa.gov/resources-tools/resources/careful-adoption-agentic-ai-services
- OWASP Top 10 for Agentic Applications 2026: https://genai.owasp.org/top-10-for-agentic-applications-2026/
- CrowdStrike — *VAPOR PANDA uses AI-driven ARTEX…*: https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/ ; Wiz — *ARTEX in the Wild*: https://www.wiz.io/blog/artex-in-the-wild-storm-0940-expands-targeting-of-it-and-software-vendors ; Huntress — *AI, Scripts, Operator: Inside the ConnectWise Attack*: https://www.huntress.com/blog/connectwise-attack-ai

**Caveats:** CrowdStrike article bodies did not load during research (titles only). AppLocker/WDAC denial of agent tooling (D10) is a design inference, not an explicit Microsoft recommendation. Verify exact Intune settings-catalog names for MDE AI-agent runtime protection against the Learn page before building D8.
