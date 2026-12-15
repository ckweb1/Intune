# Historical .NET Framework platform script

[Deutsch](README.de-DE.md)

This is the original December 2026 **Intune Windows platform PowerShell
script**, not a Win32 app. The corrected source and its ten synthetic tests
are archived here with unchanged behavior (one trailing space was removed).
This publication does not deploy or update
anything in a tenant. The date in the filename identifies the patch snapshot,
not an automatically maintained update policy.

For new deployments, use the separately versioned
[Win32 app](../Critical-DotNet-Updates/README.md), which has stronger file
evidence, bounded logging, detection and requirement scripts. Its immutable
0.1.0 package is not changed by this archive.

## Platform-script setup and behavior

- Upload `Install-CriticalDotNet-202612.ps1` under Intune Windows platform
  scripts, not as an app. Run as SYSTEM (logged-on credentials: No),
  64-bit PowerShell on 64-bit clients: Yes, signature enforcement: No for
  this unsigned historical source. Obtain tenant-specific deployment approval.
- Existing supported Windows clients and full .NET Framework are required.
  Package URLs and hashes are pinned to December 8, 2026. Windows 10 needs
  applicable ESU/servicing prerequisites; none are supplied or bypassed.
  Missing frameworks, unknown builds and unsupported architectures fail.
- `-DetectOnly` reports applicability and exact KB registration without
  installing, downloading or scheduling restarts. KB registration alone
  does not establish a current security-file baseline.
- Installation downloads the selected Microsoft MSU, verifies its pinned hash,
  then runs WUSA `/quiet /norestart`. Failures remain failures. Native timeout
  does not terminate servicing or delete its active payload.
- **Unlike the Win32 app, this script creates its own SYSTEM restart task**
  named `Intune-CriticalDotNet-202612-Restart` when restart is required.
  It schedules a ten-minute shutdown warning before a one-day deadline and
  skips the restart if a full reboot already happened. Offline execution can
  delay the deadline. It does not use Win32 assignment restart settings.
- It does not modify update rings, install the separate Windows/IIS OOB,
  enable Windows features or offer uninstall/automatic rollback.

## Limitations and recovery

This historical version writes execution output/errors for Intune, but has
**no dedicated rotating log, versioned state or Win32 detection contract**.
An already registered exact KB avoids reinstalling it; supersedence is not
validated through security files. Successful execution does not prove runtime
protection or absence of compromise. A 3010 result schedules the restart before
delayed KB registration can fail verification.

Standalone .NET 3.5 on build 28000 needs separate verified handling; the script
can report partial completion after updating .NET 4.8.1. No standalone .NET 3.5
replacement is implemented. No newer update lookup was performed for this
archive publication.

Native installation/reboot qualification is not established by the synthetic
tests. Inspect private Intune execution results and endpoint servicing state
after a full reboot. There is no backup/import or automated rollback path.
Removing a platform-script assignment does not remove an existing scheduled
restart task or uninstall a Microsoft patch; any task removal needs separate
authorization. Do not assign both this script and the Win32 app to the same
devices as competing restart mechanisms.

## Offline validation

Run using the existing Pester 3-compatible runner in Windows PowerShell:

```powershell
$result = Invoke-Pester -Script .\Critical-DotNet-PlatformScript\Install-CriticalDotNet-202612.Tests.ps1 -PassThru
if ($result.FailedCount -gt 0) { throw 'Platform-script tests failed.' }
```

Tests mock installer, network and scheduled-task writes. Never commit tokens,
tenant/group/device identifiers, private exports or production logs.
