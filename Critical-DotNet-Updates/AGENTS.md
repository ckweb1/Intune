# Critical .NET Framework Win32 app guardrails

These rules apply only to this directory. Do not alter the unrelated Cloud PKI
or Teams scripts while working on this app.

- Inspect the worktree first. Preserve unrelated work. Never commit, push,
  publish, assign an app or install an MSU without authorization for that task.
- App version, patch release and Microsoft KB numbers are separate identities.
  Bump `src/app.json` and `intune-settings.json` together and update the changelog.
  Published versioned artifacts are immutable; never silently replace a release.
- Keep source LF-normalized and versioned `dist` bytes unchanged according to
  root `.gitattributes`. Never apply source formatters to checksum-protected assets.
- Pin official Microsoft package URLs and integrity digests. Verify every new
  KB/build/framework/architecture mapping and security file baseline against
  Microsoft sources. Never guess a fallback or treat WUSA "not applicable" as success.
- Use native Windows architecture and 64-bit PowerShell on 64-bit Windows.
  Windows clients only. Do not install absent frameworks, enable IIS, bypass
  ESU/licensing checks, alter update rings or replace standalone .NET 3.5.
- Require actual file evidence or explicitly marked native staging evidence.
  Distinguish app detection, disk baseline, pending restart and runtime protection.
  A wrapper exit, QFE entry, marker or Intune report alone is not proof of protection.
- WUSA must run with `/quiet /norestart`. Do not kill Windows servicing on timeout.
  Intune controls the restart. For the current one-day deadline, configure 3010
  as Hard reboot with 1440-minute assignment grace; Soft reboot does not enforce it.
- Log versions, KBs, phases and failures in bounded CMTrace logs using UTC.
  Logging failures stop installation. Keep state machine-readable and protected
  from non-administrator writes. Never use a success-shaped fallback.
- No credentials, tenant/group/device IDs, private exports, production logs,
  Microsoft MSUs or preparation-tool binaries in source control or releases.
  `.intunewin` is not secret storage: it contains its own decryption information.
- Use the pinned official tool in `toolchain.json`, verify SHA-256 before running,
  and review its license first. Keep tooling task-local; no global policy changes.
- Run `Test-CriticalDotNet.ps1` and `Build-CriticalDotNet.ps1`; validate decrypted
  package contents against source hashes. Use synthetic tests: never patch the
  test workstation or tenant as a substitute for offline validation.
- Update English and German documentation. Report PASS, FAIL, NOT_RUN and
  ENVIRONMENT_LIMITATION accurately. Native installation/reboot validation needs
  separately authorized disposable Windows clients; never invent it.
- Uninstall and automated patch rollback are unsupported. Preserve security fixes
  and existing valid state on failure. Do not promise backup/import recovery.
