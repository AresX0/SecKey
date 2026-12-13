param(
    [Parameter(Mandatory = $true)]
    [string]$Tag,
    [string]$Configuration = "Release",
    [string]$Runtime = "win-x64",
    [string]$SigningCertificateThumbprint = $env:SECKEY_SIGNING_CERT_THUMBPRINT,
    [string]$Repository = "AresX0/SecKey",
    [string]$NotesFile = ""
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $repoRoot

$productVersion = $Tag.Trim().TrimStart('v', 'V')
if ($productVersion -notmatch '^(\d+)\.(\d+)\.(\d+)(?:\.\d+)?$') {
    throw "Tag '$Tag' does not map to a valid MSI product version (expected vX.Y.Z)."
}
if ([string]::IsNullOrWhiteSpace($SigningCertificateThumbprint)) {
    throw "Set SECKEY_SIGNING_CERT_THUMBPRINT or pass -SigningCertificateThumbprint before publishing a release."
}
$thumbprint = $SigningCertificateThumbprint -replace '\s', ''

# Releases must be built from a commit that already exists on GitHub so the tag matches the published source.
$headCommit = (& git -C $repoRoot rev-parse HEAD).Trim()
& git -C $repoRoot fetch --quiet origin
if ($LASTEXITCODE -ne 0) {
    throw "Unable to fetch origin to confirm the release commit is published."
}
& git -C $repoRoot merge-base --is-ancestor $headCommit origin/main
if ($LASTEXITCODE -ne 0) {
    throw "HEAD $headCommit is not on origin/main. Push the release commit before publishing."
}
$dirtyTrackedFiles = & git -C $repoRoot status --porcelain --untracked-files=all -- SecKey.App SecKey.Core SecKey.Graph SecKey.Cli SecKey.Tests installer SecKey.slnx
if ($dirtyTrackedFiles) {
    throw "Source files have uncommitted changes. Commit and push them before publishing:`n$($dirtyTrackedFiles -join "`n")"
}

Write-Host "Building MSI for tag $Tag (ProductVersion=$productVersion)..." -ForegroundColor Cyan
& (Join-Path $PSScriptRoot 'build-msi.ps1') -Configuration $Configuration -Runtime $Runtime -ProductVersion $productVersion -SigningCertificateThumbprint $thumbprint

$builtMsiPath = Join-Path $repoRoot "artifacts\installer\SecKey-$Configuration-$Runtime.msi"
if (-not (Test-Path $builtMsiPath)) {
    throw "Expected MSI not found: $builtMsiPath"
}

$releaseDir = Join-Path $repoRoot "artifacts\release\$Tag"
New-Item -ItemType Directory -Path $releaseDir -Force | Out-Null
$msiPath = Join-Path $releaseDir "SecKey-$productVersion-$Runtime.msi"
Copy-Item -LiteralPath $builtMsiPath -Destination $msiPath -Force

$signature = Get-AuthenticodeSignature -FilePath $msiPath
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $thumbprint) {
    throw "Guardrail failure: $msiPath is not validly signed by certificate $thumbprint."
}

# Public certificate only; administrators deploy it to Trusted Root and Trusted Publishers so clients can verify updates.
$certificatePath = Join-Path $releaseDir 'SecKey-CodeSigning.cer'
[System.IO.File]::WriteAllBytes($certificatePath, $signature.SignerCertificate.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert))

$existingRelease = $null
$releaseJson = gh release view $Tag -R $Repository --json tagName,isDraft 2>$null
if ($LASTEXITCODE -eq 0) {
    $existingRelease = $releaseJson | ConvertFrom-Json
}

if ($null -eq $existingRelease) {
    Write-Host "Creating draft release $Tag at $headCommit..." -ForegroundColor Cyan
    $createArgs = @('release', 'create', $Tag, '-R', $Repository, '--draft', '--target', $headCommit, '--title', "SecKey v$productVersion")
    if (-not [string]::IsNullOrWhiteSpace($NotesFile)) {
        $createArgs += @('--notes-file', $NotesFile)
    } else {
        $createArgs += '--generate-notes'
    }
    & gh @createArgs | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to create release $Tag."
    }
}

$localHashes = @{}
foreach ($assetPath in @($msiPath, $certificatePath)) {
    $localHashes[(Split-Path $assetPath -Leaf)] = (Get-FileHash $assetPath -Algorithm SHA256).Hash.ToLowerInvariant()
}

Write-Host "Uploading release assets to $Tag..." -ForegroundColor Cyan
gh release upload $Tag $msiPath $certificatePath -R $Repository --clobber | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Failed to upload release assets to $Tag."
}

$release = gh release view $Tag -R $Repository --json assets,isDraft | ConvertFrom-Json
foreach ($name in $localHashes.Keys) {
    $asset = $release.assets | Where-Object { $_.name -eq $name } | Select-Object -First 1
    if ($null -eq $asset) {
        throw "Guardrail failure: uploaded asset $name not found on release $Tag."
    }
    $remoteDigest = ($asset.digest -replace '^sha256:', '').ToLowerInvariant()
    if ($remoteDigest -ne $localHashes[$name]) {
        throw "Guardrail failure: remote digest mismatch for $name. Local=$($localHashes[$name]) Remote=$remoteDigest"
    }
}

if ($release.isDraft) {
    gh release edit $Tag -R $Repository --draft=false --latest | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to publish release $Tag."
    }
}

Write-Host "Release published and assets verified." -ForegroundColor Green
Write-Host "MSI: $(Split-Path $msiPath -Leaf)" -ForegroundColor Green
Write-Host "SHA256: $($localHashes[(Split-Path $msiPath -Leaf)])" -ForegroundColor Green
Write-Host "Signer: $($signature.SignerCertificate.Subject) ($thumbprint)" -ForegroundColor Green
