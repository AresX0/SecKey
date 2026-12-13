param(
    [string]$Configuration = "Release",
    [string]$Runtime = "win-x64",
    [string]$ProductVersion = "",
    [string]$SigningCertificateThumbprint = $env:SECKEY_SIGNING_CERT_THUMBPRINT,
    [string]$TimestampServer = "http://timestamp.digicert.com",
    [string]$SignToolPath = $env:SECKEY_SIGNTOOL_PATH
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$workspaceRoot = Split-Path -Parent $repoRoot
$publishDir = Join-Path $repoRoot "artifacts\publish\SecKey.App"
$outDir = Join-Path $repoRoot "artifacts\installer"
$wixFile = Join-Path $PSScriptRoot "wix\SecKey.Product.wxs"
$versionPropsPath = Join-Path $repoRoot "Directory.Build.props"

function Get-ConfiguredVersion {
    if (-not (Test-Path $versionPropsPath)) {
        return "1.0.0.8"
    }

    $props = [xml](Get-Content $versionPropsPath -Raw)
    $versionNode = $props.Project.PropertyGroup.Version | Where-Object { $_ } | Select-Object -First 1
    if ([string]::IsNullOrWhiteSpace($versionNode)) {
        return "1.0.0.8"
    }

    return $versionNode.Trim()
}

function Set-ConfiguredVersion {
    param([Parameter(Mandatory = $true)][string]$Version)

    if (-not (Test-Path $versionPropsPath)) {
        throw "Version file not found: $versionPropsPath"
    }

    $propsContent = Get-Content $versionPropsPath -Raw
    foreach ($elementName in @('Version', 'FileVersion', 'AssemblyVersion', 'InformationalVersion')) {
        $propsContent = $propsContent -replace "<$elementName>[^<]+</$elementName>", "<$elementName>$Version</$elementName>"
    }

    Set-Content -Path $versionPropsPath -Value $propsContent -NoNewline
}

function Increment-Version {
    param([Parameter(Mandatory = $true)][string]$Version)

    $parts = $Version.Trim().TrimStart('v', 'V').Split('.')
    if ($parts.Count -lt 4) {
        $parts = @($parts[0], $parts[1], $parts[2], '0')
    }

    $major = [int]$parts[0]
    $minor = [int]$parts[1]
    $build = [int]$parts[2]
    $revision = [int]$parts[3]
    $revision++

    return "$major.$minor.$build.$revision"
}

function Resolve-ProductVersion {
    param([string]$Requested)

    if (-not [string]::IsNullOrWhiteSpace($Requested)) {
        $normalized = $Requested.Trim().TrimStart('v', 'V')
        if ($normalized -match '^(\d+)\.(\d+)\.(\d+)(?:\.\d+)?$') {
            return "$($Matches[1]).$($Matches[2]).$($Matches[3])"
        }

        throw "Invalid ProductVersion '$Requested'. Expected semantic version like 1.0.2 or v1.0.2."
    }

    $tag = ""
    try {
        $tag = (& git -C $repoRoot describe --tags --abbrev=0 2>$null).Trim()
    }
    catch {
        $tag = ""
    }

    if (-not [string]::IsNullOrWhiteSpace($tag)) {
        $normalizedTag = $tag.Trim().TrimStart('v', 'V')
        if ($normalizedTag -match '^(\d+)\.(\d+)\.(\d+)(?:\.\d+)?$') {
            return "$($Matches[1]).$($Matches[2]).$($Matches[3])"
        }
    }

    return Get-ConfiguredVersion
}

function Resolve-HeadCommitTimeUtc {
    try {
        $commitIso = (& git -C $repoRoot log -1 --format=%cI 2>$null).Trim()
        if (-not [string]::IsNullOrWhiteSpace($commitIso)) {
            return [DateTimeOffset]::Parse($commitIso).UtcDateTime
        }
    }
    catch {
        # ignore and fall back
    }

    return (Get-Date).ToUniversalTime().AddYears(-1)
}

function Resolve-SignTool {
    if (-not [string]::IsNullOrWhiteSpace($SignToolPath)) {
        if (-not (Test-Path -LiteralPath $SignToolPath -PathType Leaf)) {
            throw "signtool.exe was not found at $SignToolPath."
        }
        $candidate = (Resolve-Path -LiteralPath $SignToolPath).Path
    } else {
        $command = Get-Command signtool.exe -ErrorAction SilentlyContinue
        $candidate = if ($command) { $command.Source } else {
            @(
                (Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'),
                (Join-Path $env:LOCALAPPDATA 'SecKeyTools\sdk-buildtools')
            ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } |
                ForEach-Object { Get-ChildItem -LiteralPath $_ -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue } |
                Where-Object { $_.FullName -match '\\x64\\' } |
                Sort-Object FullName -Descending |
                Select-Object -First 1 -ExpandProperty FullName
        }
    }

    if ([string]::IsNullOrWhiteSpace($candidate)) {
        throw "signtool.exe was not found. Install the Windows SDK signing tools or set SECKEY_SIGNTOOL_PATH."
    }

    $toolSignature = Get-AuthenticodeSignature -FilePath $candidate
    if ($toolSignature.Status -ne 'Valid' -or $toolSignature.SignerCertificate.Subject -notlike '*O=Microsoft Corporation*') {
        throw "signtool.exe at $candidate is not validly signed by Microsoft."
    }

    return $candidate
}

function Sign-AndVerifyArtifact {
    param([Parameter(Mandatory = $true)][string]$Path)

    $thumbprint = $SigningCertificateThumbprint -replace '\s', ''
    $certificate = @(
        Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My |
            Where-Object { $_.Thumbprint -eq $thumbprint -and $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date) }
    ) | Select-Object -First 1
    if (-not $certificate) {
        throw "A valid code-signing certificate with private key and thumbprint $thumbprint was not found in the Windows certificate stores."
    }

    $codeSigningEku = $certificate.EnhancedKeyUsageList | Where-Object { [string]$_.ObjectId -eq '1.3.6.1.5.5.7.3.3' }
    if (-not $codeSigningEku) {
        throw "Certificate $thumbprint does not have the Code Signing EKU."
    }

    $signTool = Resolve-SignTool
    & $signTool sign /fd SHA256 /tr $TimestampServer /td SHA256 /sha1 $thumbprint /v $Path
    if ($LASTEXITCODE -ne 0) {
        throw "signtool failed to sign $Path with exit code $LASTEXITCODE."
    }

    $signature = Get-AuthenticodeSignature -FilePath $Path
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $thumbprint) {
        throw "Authenticode verification failed for $Path."
    }
}

$currentConfiguredVersion = Get-ConfiguredVersion
if (-not [string]::IsNullOrWhiteSpace($ProductVersion)) {
    $resolvedProductVersion = Resolve-ProductVersion -Requested $ProductVersion
    Set-ConfiguredVersion -Version $resolvedProductVersion
} else {
    $resolvedProductVersion = Increment-Version -Version $currentConfiguredVersion
    Set-ConfiguredVersion -Version $resolvedProductVersion
}
$headCommitUtc = Resolve-HeadCommitTimeUtc

Write-Host "Current configured version: $currentConfiguredVersion" -ForegroundColor Gray
Write-Host "Using MSI ProductVersion: $resolvedProductVersion" -ForegroundColor Cyan

New-Item -ItemType Directory -Path $publishDir -Force | Out-Null
New-Item -ItemType Directory -Path $outDir -Force | Out-Null

Write-Host "Publishing SecKey.App..." -ForegroundColor Cyan
dotnet publish (Join-Path $repoRoot "SecKey.App\SecKey.App.csproj") -c $Configuration -r $Runtime --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o $publishDir
if (-not [string]::IsNullOrWhiteSpace($SigningCertificateThumbprint)) {
    Sign-AndVerifyArtifact -Path (Join-Path $publishDir "SecKey.App.exe")
}

# Stage deployment content into publish output so MSI installs required manifests/assets.
$contentFolders = @("JSON", "IntuneApps", "RemediationScripts")
foreach ($folder in $contentFolders) {
    $src = Join-Path $workspaceRoot $folder
    if (-not (Test-Path $src)) {
        $src = Join-Path $repoRoot $folder
    }

    if (-not (Test-Path $src)) {
        continue
    }

    $dst = Join-Path $publishDir $folder
    if (Test-Path $dst) {
        Remove-Item -LiteralPath $dst -Recurse -Force
    }

    Write-Host "Staging content folder: $folder" -ForegroundColor Cyan
    Copy-Item -Path $src -Destination $dst -Recurse -Force
}

# Fail the build rather than ship an MSI that is missing runtime dependencies.
# Docker Desktop (Secure Browser) is a machine-wide prerequisite with its own licensing and is not redistributed.
$requiredPublishFiles = @(
    "SecKey.App.exe",
    "Assets\PlatypusToolsIntro.mp4",
    "Assets\SecureBrowser\branding\logo.png",
    "Assets\SecureBrowser\browser\Dockerfile",
    "Assets\SecureBrowser\browser\policies.json",
    "Assets\SecureBrowser\browser\policy.py",
    "Assets\SecureBrowser\browser\seccomp.json",
    "Assets\SecureBrowser\browser\start.sh",
    "Assets\SecureBrowser\browser\viewer.py",
    "Assets\SecureBrowser\browser\index.html",
    "Assets\SecureBrowser\gateway\Dockerfile",
    "Assets\SecureBrowser\gateway\proxy.py",
    "Assets\SecureBrowser\gateway\snowflake.conf",
    "Assets\SecureBrowser\gateway\torrc",
    "Assets\SecureBrowser\guard\Dockerfile",
    "Assets\SecureBrowser\guard\start.sh",
    "IntuneApps\Install-SecKeyModule\Source\private\utilities\IntuneWinAppUtil.exe"
)
$requiredPublishFolders = @("JSON", "IntuneApps", "RemediationScripts")

$missing = @()
foreach ($relative in $requiredPublishFiles) {
    if (-not (Test-Path -LiteralPath (Join-Path $publishDir $relative) -PathType Leaf)) { $missing += $relative }
}
foreach ($relative in $requiredPublishFolders) {
    $folderPath = Join-Path $publishDir $relative
    if (-not (Test-Path -LiteralPath $folderPath -PathType Container) -or -not (Get-ChildItem -LiteralPath $folderPath -Recurse -File | Select-Object -First 1)) {
        $missing += "$relative\ (empty or missing)"
    }
}
if ($missing.Count -gt 0) {
    throw "Installer dependency check failed. Missing from publish output:`n  " + ($missing -join "`n  ")
}
Write-Host "Dependency check passed: self-contained .NET runtime, native libraries, Secure Browser assets, IntuneWinAppUtil and baseline content are staged." -ForegroundColor Green

Write-Host "Ensuring WiX tool is installed..." -ForegroundColor Cyan
dotnet tool update --global wix --version 4.* | Out-Null

$env:PublishDir = $publishDir
$msiOut = Join-Path $outDir "SecKey-$Configuration-$Runtime.msi"

Write-Host "Building MSI..." -ForegroundColor Cyan
wix build $wixFile -d PublishDir=$publishDir -d ProductVersion=$resolvedProductVersion -arch x64 -o $msiOut

if (-not (Test-Path $msiOut)) {
    throw "MSI file was not produced: $msiOut"
}

if (-not [string]::IsNullOrWhiteSpace($SigningCertificateThumbprint)) {
    Sign-AndVerifyArtifact -Path $msiOut
}

$msi = Get-Item $msiOut
if ($msi.LastWriteTimeUtc -lt $headCommitUtc) {
    throw "Guardrail failure: MSI appears older than HEAD commit. Rebuild aborted."
}

$hash = (Get-FileHash $msiOut -Algorithm SHA256).Hash.ToLowerInvariant()

Write-Host "MSI created: $msiOut" -ForegroundColor Green
Write-Host "MSI SHA256: $hash" -ForegroundColor Green
