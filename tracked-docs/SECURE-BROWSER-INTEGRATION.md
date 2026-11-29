# SecKey Secure Browser

SecKey's **Secure Browser** tab is a native C#/.NET controller for a disposable Chromium container. It intentionally does not include VM provisioning or sample transfer.

## Features

- Ordinary Tor and Snowflake transports.
- Optional provider-issued WireGuard configuration underneath Tor.
- Chromium, Tor, and a trusted firewall sidecar in separate container roles.
- Loopback-only noVNC viewer on a random port with per-session Basic authentication.
- No direct-Internet fallback when Tor bootstrap fails.
- Host-side URL validation before bookmarked destinations enter the container.
- Browser bookmarks stored locally without host-side DNS, preview, or metadata requests.
- Stop and wipe operations that remove the disposable profile and downloads while retaining bookmarks.
- Telegram Web opened only inside the isolated browser.

## Isolation controls

Chromium has a read-only root filesystem, no host mounts, no Docker socket, no added Linux capabilities, `no-new-privileges`, a custom seccomp profile, CPU/process/memory limits, and RAM-backed temporary storage. A separate `NET_ADMIN` guard shares Chromium's network namespace and installs firewall rules allowing only the Tor SOCKS endpoint. The guard, gateway, and viewer ports are not directly exposed to the host except for the authenticated loopback viewer.

The browser is Chromium routed through Tor, not Tor Browser. It is not an anonymity guarantee or a certified malware sandbox. Browser, hypervisor, and kernel escapes remain possible. Local administrators and malware can access loopback services or inspect host process state.

## Prerequisites

- Windows x64.
- Docker Desktop using Linux containers.
- Docker Engine 28 or later.
- Organization approval for Docker Desktop licensing and image downloads.
- Defender/App Control policy review where Docker and WSL are managed.

Use **Prepare browser images** in SecKey only after reviewing the trusted clear-Internet downloads. Docker must be started before the browser can run.

## Microsoft guidance

- [Intune settings for WSL](https://learn.microsoft.com/windows/wsl/intune)
- [App Control for Business](https://learn.microsoft.com/windows/security/application-security/application-control/app-control-for-business/appcontrol)
- [Microsoft Defender network protection](https://learn.microsoft.com/defender-endpoint/network-protection)
- [Defender for Endpoint plug-in for WSL](https://learn.microsoft.com/defender-endpoint/mde-plugin-wsl)
- [WebView2 security best practices](https://learn.microsoft.com/microsoft-edge/webview2/concepts/security)
- [Microsoft Edge Application Guard](https://learn.microsoft.com/deployedge/microsoft-edge-security-windows-defender-application-guard)

Microsoft Edge Application Guard is deprecated and unavailable on Windows 11 24H2 and later, so SecKey does not depend on it. Managed Edge policies are separate from the Chromium container trust domain.

## Threat context

Microsoft Threat Intelligence's [ARTEX report](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) describes agentic frameworks that use browser automation and shell tools to conduct high-speed reconnaissance and exploitation. SecKey does not provide an automated crawler or an offensive agent. It blocks research browsing when Tor fails, keeps URLs and bookmarks out of the host browser, and documents that Defender network protection or enterprise indicators may block Tor or rapid requests.

## Security review follow-up

The secure-browser integration retains the following controls:

- SecKey Graph credentials and MSAL state are not passed to the browser service.
- WireGuard private keys are not exported or displayed by SecKey.
- Viewer passwords are process-memory-only and removed with the session.
- WebSocket upgrades require a loopback `Origin`.
- Docker CLI invocation uses argument arrays rather than shell strings.
- Bookmarked and VPN inputs are validated before use.
- Update assets require a GitHub SHA-256 digest, matching size, and a trusted Authenticode signer.
- Automatic ZIP updates are disabled.
- NuGet vulnerability scanning reports no vulnerable packages in the current source tree.
