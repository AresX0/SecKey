Build MSI:
  pwsh -ExecutionPolicy Bypass -File .\installer\build-msi.ps1

Notes:
  - The generated MSI is configured as a per-user install (no admin elevation required).
  - Files are installed under the current user's LocalAppData folder.
  - A Start Menu shortcut named "SecKey" is created.
  - Same-version MSI reinstalls are allowed for recovery and re-deploy scenarios.

Output:
  .\artifacts\installer\SecKey-Release-win-x64.msi

Publish a signed GitHub release (required for in-app updates):
  $env:SECKEY_SIGNING_CERT_THUMBPRINT = '<code-signing certificate thumbprint>'
  pwsh -ExecutionPolicy Bypass -File .\installer\publish-release-asset.ps1 -Tag v1.2.3

  - Commit and push the release source to origin/main first; the script refuses an unpublished or dirty HEAD.
  - The script builds, signs and verifies SecKey.App.exe and the MSI, creates the release if needed,
    uploads SecKey-<version>-win-x64.msi plus the public SecKey-CodeSigning.cer, verifies GitHub's
    SHA-256 digests, and then marks the release as latest.
  - signtool.exe is taken from PATH, SECKEY_SIGNTOOL_PATH, the Windows SDK, or
    %LOCALAPPDATA%\SecKeyTools\sdk-buildtools (Microsoft.Windows.SDK.BuildTools NuGet package).

In-app update requirements:
  - SecKey only installs an update when the MSI has GitHub's SHA-256 digest, a Valid Authenticode
    signature, and the same signer issuer and subject as the installed SecKey.App.exe.
  - Sign every future release with the same certificate. To rotate it, set SECKEY_UPDATE_PUBLISHER_ISSUER
    and SECKEY_UPDATE_PUBLISHER_SUBJECT on clients for the transition.
  - The current certificate is self-signed. Deploy SecKey-CodeSigning.cer from the release to
    Trusted Root Certification Authorities and Trusted Publishers on every client (for example
    with an Intune trusted certificate profile); otherwise the signature is not Valid and update is blocked.
  - Releases v1.0.5 and earlier are unsigned and cannot auto-update; install v1.0.6 or later manually once.
