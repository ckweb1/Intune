# Critical .NET Framework updates - Win32 app

[Deutsch](README.de-DE.md) | [Guardrails](AGENTS.md) | [Changelog](CHANGELOG.md)

**App version 0.2.0; Microsoft patch release 2026-12-08.** These are separate
versions. Checked on 2026-12-12: no newer .NET Framework fix was found.
Microsoft's December 11 guidance still recommends the December 8 .NET fixes
and the separate December 10 Windows security OOB.

This is a current-only SYSTEM Win32 remediation app, not a permanent update
approval policy. It preserves existing update rings and future update cadence.
It does not fix the separate IIS/Windows vulnerabilities or remediate compromise.

## Downloads and integrity

- [Versioned package and supporting files](dist/0.2.0/)
- [GitHub pilot release (0.2.0)](https://github.com/ckweb1/Intune/releases/tag/critical-dotnet-v0.2.0)
- [Previous GitHub release (0.1.0)](https://github.com/ckweb1/Intune/releases/tag/critical-dotnet-v0.1.0)
- [SHA-256 checksums](dist/0.2.0/SHA256SUMS.txt)
- [Package-content/build verification](dist/0.2.0/build-report.json)
- [Installation source](src/Install.ps1), [manifest](src/app.json),
  [offline tests](Test-CriticalDotNet.ps1), [build script](Build-CriticalDotNet.ps1)

Check every asset against `SHA256SUMS.txt` before uploading. The package contains only our
scripts and manifest: no MSUs, preparation tool, credentials, tenant/device data
or production logs. It downloads the applicable pinned MSU on each endpoint.
An `.intunewin` contains its own decryption information; it is not secret storage.
Root `.gitattributes` normalizes source to LF but preserves all versioned asset
bytes, including generated script BOMs/line endings. Never format `dist/` files.

Six Windows 11 MSUs use Microsoft-published SHA-256 digests. The five Windows 10
entries only publish SHA-1 in the catalogue; those digests are retained explicitly.
Native WUSA also validates Microsoft package signatures and applicability.
Hashes detect changed bytes, not publisher identity. The release assets always
have SHA-256 checksums.

## Adopting the app in another GitHub repository

1. **For Intune setup only**, download all pilot release assets, check them
   against `SHA256SUMS.txt` and follow the setup below. No rebuild is required.
2. **To maintain the app yourself**, copy `Critical-DotNet-Updates/` from the
   [tagged source](https://github.com/ckweb1/Intune/tree/critical-dotnet-v0.2.0/Critical-DotNet-Updates)
   into your repository without changing its directory structure. Merge the
   four app/workflow rules from [`.gitattributes`](../.gitattributes) into your
   root `.gitattributes` to preserve the package and script bytes.
3. Optionally copy the [validation workflow](../.github/workflows/critical-dotnet.yml)
   into `.github/workflows/`. Run the local tests below from your repository
   root before publishing a release of your own. Review Microsoft's tool license
   before rebuilding; do not redistribute MSUs or the packaging tool.

Record the source tag and attribution. The public repository has no general
source license; confirm redistribution permission with the rights holder
before republishing. Tenant configuration, assignments and production logs
are not part of the handoff.

## Supported devices and prerequisites

| Windows client build | Existing framework | Target KB | Native architectures |
| --- | --- | --- | --- |
| 19045 / Windows 10 22H2 | 4.8 | 5137288 | x86, x64, ARM64 |
| 19045 / Windows 10 22H2 | 4.8.1 | 5137285 | x86, x64 |
| 26100 or 26200 / Windows 11 24H2 or 25H2 | 4.8.1 | 5137282 | x64, ARM64 |
| 26300 / Windows 11 26H2 | 4.8.1 | 5137299 | x64, ARM64 |
| 28000 / Windows 11 26H1 | 4.8.1 | 5137297 | x64, ARM64 |

Requirements: supported/licensed Windows client, existing full framework,
Intune enrollment and IME, SYSTEM execution, native 64-bit PowerShell on 64-bit
Windows, direct HTTPS access to the exact Microsoft CDN hosts in `src/app.json`,
and sufficient servicing/disk space. Windows 10 requires applicable ESU and
servicing prerequisites; the app never supplies licenses or bypasses checks.
Graph, interactive authentication and additional PowerShell modules are not needed
on endpoints. HTTP redirects, oversized or mismatched downloads fail closed.

Existing optional .NET 3.5 is checked on the Windows versions whose MSU includes it.
**Standalone .NET 3.5 on build 28000 is unsupported**: the requirement/installer
fails explicitly rather than guessing KB5138063 applicability or replacing the product.
Servers, unknown builds and missing frameworks are unsupported. No framework,
IIS feature or Windows optional feature is enabled.

## Intune setup - mandatory settings

Use the [operator checklist](intune-settings.json); it is **not a Graph import
payload** and does not create or assign an app. A tenant-specific deployment
requires fresh approval and verified target groups.

1. Add a **Windows app (Win32)** and upload `CriticalDotNet-0.2.0.intunewin`.
2. Set **Installer type: PowerShell script** and upload `Install-CriticalDotNet-0.2.0.ps1`;
   install behavior **System**, timeout **60 minutes**, 32-bit on 64-bit clients **No**.
3. Upload `Uninstall-CriticalDotNet-0.2.0.ps1` as the uninstall script;
   **Allow available uninstall: No**. If Multi-Admin Approval is enabled, add
   the scripts to the app after creation and before assigning it.
   This command deliberately fails without removing Microsoft security patches.
4. Restart behavior: **Determine behavior based on return codes**.
   Set **0 = Success**, **3010 = Hard reboot**, **1618 = Retry**, **1 = Failed**.
5. Select x86, x64 and ARM64, minimum Windows 10 22H2. Add the generated
   `Require-CriticalDotNet-0.2.0.ps1` as a requirement: Boolean equals True,
   run as 32-bit on 64-bit clients = No, logged-on credentials = No.
6. Upload generated `Detect-CriticalDotNet-0.2.0.ps1` as custom detection:
   run as 32-bit = No. Both generated scripts are self-contained; do not upload
   the development entrypoints from `src/` alone.
7. Scripts are unsigned. Signature enforcement = No for this release; if your
   organization requires signing, use its approved signing process and validate
   new package/script hashes. No execution policy is changed globally.
8. Assign **Required**, availability and installation deadline **As soon as possible**.
   Show restart notifications; enable restart grace **1440 minutes**, countdown
   **10 minutes**, snooze **No**.

**3010 is deliberately Hard reboot.** Microsoft documents that Soft reboot only
notifies users and ignores assignment grace settings. Hard reboot blocks subsequent
Win32 installations until restart. The app itself uses WUSA `/quiet /norestart`;
it creates no restart task and does not run shutdown. The one-day deadline is
enforced by the correctly configured Intune assignment, not by the package alone.
Do not use “always force restart”: already patched clients returning 0 need no
new restart unless Windows already reports one pending.

IME checks for new Win32 assignments approximately hourly; offline/stale devices,
servicing contention and download/installation time can delay execution. “ASAP”
does not promise an immediate fleet-wide installation.

## Detection, logging and monitoring

State and per-entrypoint CMTrace logs live in `%ProgramData%\IntuneCriticalDotNet`,
writable only by Administrators/SYSTEM. `Install.log`, `Detect.log` and `Require.log`
each rotate at 1 MiB, retaining one `.lo_` file. Messages include app version,
patch release, target KB, phases, file evidence and explicit failures with UTC
timestamps. No tenant, device/user identity or credentials are collected.
Keep operational logs private; never commit endpoint state or unsanitized reports.

Detection checks the versioned execution record and current `System.Web.dll`
security-file baselines, including x86/native directories and enabled .NET 3.5.
Minimum versions are sourced from Microsoft's KB file-information CSVs and are
listed in the manifest. Current or newer files in the same framework version
family avoid downgrades, even if the exact older KB is no longer listed.
This verifies the ASP.NET security component, not every reliability fix in the KB.

- `FixOnDisk`: required security files meet the baseline; no restart currently reported.
- `FixOnDiskRestartPending`: file baseline met, but Windows or the same-boot
  native installation still requires a restart.
- `StagedRestartRequiredUnverified`: native 3010 or registered KB plus pending
  servicing proves staging, **not completed security-file verification**.
  This is app detection for Intune restart orchestration, not a protection claim.
  After reboot, missing/old files cause detection failure.
- Missing/stale marker alone, old files without valid staging, corrupted state,
  unsupported configuration, WUSA non-applicability and failed integrity are not success.

WUSA busy/timeout is Intune Retry; running servicing is never killed. The download
limit is five minutes/256 MiB and native wait is fifteen minutes. An active
servicing payload is retained, then cleaned on a later run when no WUSA is running.
Installer retries do not reinstall an already verified or same-boot staged fix.
Logs must be writable before installation begins; logging errors stop the app.

Review Intune app/device status and local logs, then verify current file evidence
after the required **full Windows restart**. “Installed” or a saved app marker
does not prove runtime protection, absence of compromise, or completion on other
devices. IIS/app-pool recycling is not a substitute for Microsoft's required reboot.

## Build, test, version and recovery

Windows PowerShell 5.1 and .NET Framework 4.7.2 or newer are needed on the build host.
Review the [official Microsoft tool license](https://github.com/microsoft/Microsoft-Win32-Content-Prep-Tool/blob/1d6cfcbdf8c28edc596337031f74df951f38f718/Microsoft%20License%20Terms%20For%20Win32%20Content%20Prep%20Tool.pdf)
before downloading/using it. Version/commit/SHA-256 are pinned in
[toolchain.json](toolchain.json). No global installation or policy change is needed.

```powershell
.\Critical-DotNet-Updates\Test-CriticalDotNet.ps1
.\Critical-DotNet-Updates\Build-CriticalDotNet.ps1 -AcceptMicrosoftToolLicense
```

Tests use synthetic fixtures and never run WUSA, restart Windows, register tasks
or contact a tenant. They execute the bundled scripts in isolated PowerShell
processes to verify actual Intune STDOUT/exit contracts with mocked device data.
When the current version exists in `dist/`, tests also verify every asset checksum,
decrypted package source and exact generated-script bytes against current source.
The read-only GitHub validation workflow runs these tests and a fresh package
build after app changes; it does not deploy or publish releases.
The build verifies the official tool before execution,
generates self-contained scripts, then validates the actual encrypted container,
MAC, decrypted SHA-256/size, exact file allowlist and every source-file hash.
`build-report.json` records results without private paths or encryption keys.

Versioned artifacts are immutable. Rebuild into a fresh directory:

```powershell
.\Critical-DotNet-Updates\Build-CriticalDotNet.ps1 -AcceptMicrosoftToolLicense -OutputRoot "$env:TEMP\CriticalDotNet-Rebuild"
```

The official preparation tool uses random encryption; rebuilding identical source
does **not** produce identical `.intunewin` bytes. Compare verified decrypted
source hashes for reproducibility, and use the published SHA-256 for asset integrity.
For changes, bump the app version and checklist together, update both languages,
run tests/build, publish a new immutable `critical-dotnet-v<version>` release.
Use Intune app supersedence with **Uninstall previous version = No**.

No automatic uninstall, patch rollback or browser backup/import is implemented.
For recovery, remove/pause the **specific app assignment**, inspect its explicit
errors and preserve installed patches; correct prerequisites or publish a verified
new version. Do not erase state/logs to manufacture a successful detection.

Validated: offline tests and package contents. Client rollout, native MSU
installation and post-restart verification are **NOT_RUN**.
Use a separately authorized disposable pilot client before production rollout.

## Microsoft references

- [.NET release notes](https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update)
- [December 11 exploitation and mitigation guidance](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/)
- [Win32 app setup](https://learn.microsoft.com/en-us/intune/app-management/deployment/add-win32)
- [Restart grace limitations](https://learn.microsoft.com/en-us/intune/app-management/deployment/win32#set-win32-app-availability-and-notifications)
