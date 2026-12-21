# Changelog

App versions are independent of the Microsoft patch release.

## 0.2.0 - 2026-12-21

- Use Intune's native Win32 PowerShell script installer and remove CMD launchers.
- Generate standalone install and uninstall scripts alongside requirement and
  detection scripts. Patch removal remains unsupported.
- Keep the December 8 patch baseline, Windows client scope and restart behavior.

## 0.1.0 - 2026-12-12

- Initial current-only Win32 remediation for the verified December 8 .NET
  Framework packages on supported Windows clients.
- Eleven pinned architecture/framework variants, native architecture guards,
  explicit unsupported standalone .NET 3.5 handling.
- Versioned state, bounded UTC CMTrace logs, genuine security-file baselines,
  explicit native staging/restart and non-success retry/failure states.
- Independent generated requirement/detection scripts; one-day Intune restart
  checklist with 3010 deliberately mapped to Hard reboot.
- Focused offline tests and verified official-tool packaging/decrypted-content checks.
- Versioned `.intunewin` in Git and release assets, supporting files and SHA-256 sums.
- English/German setup, guardrails and supported recovery limitations.
- Native update installation/reboot and tenant app deployment are not validated.
