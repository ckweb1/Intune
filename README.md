# Intune
unsorted intune apps/ Scripts

## Critical .NET Framework Win32 app

- [English setup, prerequisites and guardrails](Critical-DotNet-Updates/README.md)
- [Deutsche Einrichtung und Einschraenkungen](Critical-DotNet-Updates/README.de-DE.md)
- [Version 0.1.0 package and SHA-256 checksums](Critical-DotNet-Updates/dist/0.1.0/)
- [Versioned release](https://github.com/ckweb1/Intune/releases/tag/critical-dotnet-v0.1.0)

Current-only December 8, 2026 .NET Framework remediation; preserves future update
cadence. No Microsoft MSUs, credentials or tenant data are published. The separate
Windows/IIS OOB is not included. Follow the documented restart/detection settings;
native installation and reboot qualification require an authorized pilot.

## Cloud PKI

- [Cloud PKI leaf certificate revocation](CloudPKI-Leaf-Certificates.md) - revoke active leaf certificates of one selected issuing CA without changing the CA.
- [PowerShell script](Revoke-CloudPkiLeafCertificates.ps1)
- [Synthetic offline tests](Test-RevokeCloudPkiLeafCertificates.ps1)

Start with `-WhatIf`. Revocation is irreversible. Never commit generated logs, CSV reports, credentials, certificates or customer-specific data.
