# Kritische .NET-Framework-Updates als Win32-App

[English](README.md) | [Regelwerk](AGENTS.md) | [Versionen](CHANGELOG.md)

**App-Version 0.1.0; Microsoft-Patchstand 08.12.2026.** App- und Patch-Version
sind getrennt. Beim Check am 12.12.2026 wurde kein neuerer .NET-Framework-Fix
gefunden. Microsoft verweist weiterhin auf die .NET-Fixes vom 8. Dezember und
das separate Windows-Sicherheits-OOB vom 10. Dezember.

Die App installiert gezielt den aktuellen Fix als SYSTEM. Sie aendert weder
Update-Ringe noch die Freigabe kuenftiger Updates. Das separate Windows/IIS-OOB
und die Bereinigung bereits kompromittierter Systeme sind nicht enthalten.

## Paket und Pruefsummen

- [Paket und Zusatzdateien im Repository](dist/0.1.0/)
- [Versioniertes GitHub-Release](https://github.com/ckweb1/Intune/releases/tag/critical-dotnet-v0.1.0)
- [SHA256SUMS.txt](dist/0.1.0/SHA256SUMS.txt)
- [Verifizierungsbericht](dist/0.1.0/build-report.json)
- [Installer](src/Install.ps1), [Manifest](src/app.json),
  [Offline-Tests](Test-CriticalDotNet.ps1), [Build](Build-CriticalDotNet.ps1)

Repository und Release enthalten exakt dieselben Paket-Bytes. Vor dem Upload
alle Dateien gegen die SHA-256-Pruefsummen pruefen. Das Paket enthaelt nur unsere
Skripte und das Manifest, keine MSUs, Microsoft-Packaging-EXE, Zugangsdaten,
Tenant-/Geraetedaten oder Produktionslogs. MSUs werden auf dem Client von den
gepinnten Microsoft-Adressen heruntergeladen.

Die sechs Windows-11-MSU-Hashes sind Microsoft-SHA-256-Werte. Fuer die fuenf
Windows-10-Varianten veroeffentlicht der Katalog nur SHA-1; diese Einschraenkung
ist ausdruecklich dokumentiert. WUSA prueft zusaetzlich Signatur und Anwendbarkeit.
Release-Dateien erhalten immer SHA-256. Ein Hash ist keine Herausgeber-Identitaet;
ein `.intunewin` ist kein Geheimnisspeicher und enthaelt seine Entschluesselungsdaten.
Root `.gitattributes` normalisiert Quellen auf LF, erhaelt aber alle versionierten
Asset-Bytes inklusive Skript-BOMs/Zeilenenden. Keine Formatter auf `dist/` anwenden.

## Unterstuetzung und Voraussetzungen

| Windows-Client-Build | Vorhandenes Framework | KB | Native Architektur |
| --- | --- | --- | --- |
| 19045 / Windows 10 22H2 | 4.8 | 5137288 | x86, x64, ARM64 |
| 19045 / Windows 10 22H2 | 4.8.1 | 5137285 | x86, x64 |
| 26100/26200 / Windows 11 24H2/25H2 | 4.8.1 | 5137282 | x64, ARM64 |
| 26300 / Windows 11 26H2 | 4.8.1 | 5137299 | x64, ARM64 |
| 28000 / Windows 11 26H1 | 4.8.1 | 5137297 | x64, ARM64 |

Erforderlich sind ein unterstuetzter/lizenzierter Windows-Client, vorhandenes
volles Framework, Intune-Enrollment mit IME, SYSTEM-Ausfuehrung, 64-Bit-PowerShell
auf 64-Bit-Windows, ausreichender Servicing-/Plattenspeicher und direkter
HTTPS-Zugriff auf die exakten Microsoft-CDN-Hosts im Manifest.
Windows 10 braucht die passenden ESU- und Servicing-Voraussetzungen; keine
Lizenzen oder Voraussetzungen werden umgangen. Auf Clients sind kein Graph,
keine interaktive Anmeldung und keine Zusatzmodule erforderlich.
HTTP-Weiterleitungen, zu grosse und falsche Downloads werden blockiert.

Optionales .NET 3.5 wird bei den kumulativen MSUs mitgeprueft. **Standalone
.NET 3.5 auf Build 28000 ist nicht implementiert**: Requirement/Installer melden
explizit einen Fehler, statt KB5138063 zu raten oder das Produkt zu ersetzen.
Server, unbekannte Builds und fehlende Frameworks sind nicht unterstuetzt.
Die App aktiviert weder IIS noch Windows-Features und installiert kein fehlendes Framework.

## Intune-Einrichtung: diese Werte sind verbindlich

[intune-settings.json](intune-settings.json) ist eine Checkliste, **kein
Graph-Import** und keine automatische Tenant-Bereitstellung. Upload/Zuweisung
brauchen eine neue, tenant- und zielgruppenspezifische Freigabe.

1. **Windows-App (Win32)** anlegen und `CriticalDotNet-0.1.0.intunewin` hochladen.
2. Installation `Install.cmd`, Verhalten **System**, Zeitlimit **60 Minuten**.
3. Deinstallation `Uninstall.cmd`, verfuegbare Deinstallation **Nein**.
   Der Befehl verweigert Patch-Entfernung mit einem protokollierten Fehler.
4. Neustartverhalten **Anhand von Rueckgabecodes bestimmen**:
   **0 = Erfolg**, **3010 = Harter Neustart**, **1618 = Wiederholen**, **1 = Fehler**.
5. x86/x64/ARM64, mindestens Windows 10 22H2. Generiertes
   `Require-CriticalDotNet-0.1.0.ps1` als Requirement hochladen:
   Boolean gleich True, 32-Bit auf 64-Bit-Clients **Nein**,
   angemeldete Benutzeranmeldedaten **Nein**.
6. Generiertes `Detect-CriticalDotNet-0.1.0.ps1` als eigene Detection:
   32-Bit **Nein**. Beide Release-Skripte sind eigenstaendig; die
   Entwicklungsdateien aus `src/` nicht alleine hochladen.
7. Die Skripte sind unsigniert: Signaturpruefung fuer dieses Release **Nein**.
   Bei Signaturpflicht den freigegebenen Unternehmensprozess nutzen und neue
   Paket-/Skript-Hashes validieren. Keine globale Execution-Policy wird geaendert.
8. **Erforderlich**, Verfuegbarkeit/Installationsdeadline **So bald wie moeglich**.
   Neustartbenachrichtigungen anzeigen, Grace Period **1440 Minuten**,
   Countdown **10 Minuten**, Snooze **Nein**.

**3010 ist absichtlich ein harter Neustart.** Laut Microsoft ignoriert
Soft Reboot die Grace Period und zeigt nur eine Meldung. Hard Reboot blockiert
weitere Win32-Installationen bis zum Neustart. WUSA laeuft mit `/quiet /norestart`;
die App erstellt keine Neustartaufgabe und fuehrt kein Shutdown aus.
Die Ein-Tages-Frist kommt aus der korrekt eingerichteten Intune-Zuweisung,
nicht aus dem Paket alleine. Kein pauschales Neustart-Erzwingen konfigurieren:
bereits gepatchte Clients liefern 0 und brauchen keinen neuen Neustart, sofern
Windows keinen ausstehenden Neustart meldet.

IME prueft neue Win32-Zuweisungen etwa stuendlich. Offline-Geraete, Servicing,
Downloads und Installationen koennen verzoegern; ASAP bedeutet nicht
sofortige Installation auf allen Clients.

## Detection, Logging und Kontrolle

Unter `%ProgramData%\IntuneCriticalDotNet` liegen maschinenlesbarer Versionsstatus
und `Install.log`, `Detect.log`, `Require.log` im CMTrace-Format. Schreibzugriff
nur fuer Administrators/SYSTEM. Je Log maximal 1 MiB plus eine `.lo_`-Datei.
Protokolliert werden Version, Patchstand, KB, Phasen, Datei-Evidenz und Fehler
mit UTC-Zeitstempeln, nicht Tenant-/Benutzer-/Geraeteidentitaeten oder Credentials.
Produktionslogs und Client-State privat halten und nie ins Repository laden.

Detection verlangt einen passenden App-Ausfuehrungsnachweis und aktuelle
`System.Web.dll`-Sicherheitsversionen fuer x86/native Framework-Verzeichnisse
sowie aktiviertes .NET 3.5. Mindestversionen stammen aus den offiziellen
KB-Datei-CSV-Listen und stehen im Manifest. Gleich hohe/neue Versionen derselben
Framework-Versionsfamilie verhindern Downgrades, auch wenn die alte KB ersetzt wurde.
Damit wird die ASP.NET-Sicherheitskomponente, nicht jede Qualitaetskorrektur der KB nachgewiesen.

- `FixOnDisk`: Sicherheitsdateien mindestens auf Baseline; aktuell kein Neustart gemeldet.
- `FixOnDiskRestartPending`: Dateien passen, aber Windows oder die native
  Installation im aktuellen Boot fordert weiterhin einen Neustart.
- `StagedRestartRequiredUnverified`: native 3010 bzw. KB plus Pending-Servicing
  belegen Staging, **nicht den abgeschlossenen Sicherheitsnachweis**.
  Dies ermoeglicht Intune-Neustartsteuerung, ist aber kein Schutzstatus.
  Nach einem Neustart muessen die Dateien stimmen, sonst schlaegt Detection fehl.
- Marker allein, falsche/alte Dateien ohne gueltiges Staging, korrupter State,
  unsupported Konfiguration, Hashfehler und WUSA-Nichtanwendbarkeit sind kein Erfolg.

WUSA-busy/Timeout bedeutet Intune Retry. Laufendes Servicing wird nicht beendet.
Downloadlimit: fuenf Minuten/256 MiB; nativer Wait: 15 Minuten.
Aktive Servicing-Downloads bleiben erhalten und werden bei einem spaeteren
Lauf ohne aktives WUSA bereinigt. Verifizierte oder im selben Boot vorgemerkte
Updates werden nicht erneut installiert. Logging-Fehler stoppen die Installation.

Intune-Status und lokale Logs pruefen; nach dem erforderlichen **vollstaendigen
Windows-Neustart** aktuelle Datei-Evidenz kontrollieren. Intune “Installiert”,
ein Marker oder eine QFE-Zeile allein belegen weder Laufzeitschutz noch eine
kompromissfreie Flotte. IIS-/App-Pool-Recycling ersetzt den erforderlichen Reboot nicht.

## Build, Versionierung und Recovery

Build-Host: Windows PowerShell 5.1 und .NET Framework mindestens 4.7.2.
Vor Download/Nutzung [Microsoft-Lizenz](https://github.com/microsoft/Microsoft-Win32-Content-Prep-Tool/blob/1d6cfcbdf8c28edc596337031f74df951f38f718/Microsoft%20License%20Terms%20For%20Win32%20Content%20Prep%20Tool.pdf)
pruefen. Tool-Version, Commit und SHA-256 stehen in [toolchain.json](toolchain.json).
Keine globale Installation oder Sicherheitsrichtlinien-Aenderung.

```powershell
.\Critical-DotNet-Updates\Test-CriticalDotNet.ps1
.\Critical-DotNet-Updates\Build-CriticalDotNet.ps1 -AcceptMicrosoftToolLicense
```

Tests nutzen synthetische Fixtures; kein WUSA, Neustart, Task-Registration oder
Tenant-Zugriff. Die gebuendelten Skripte werden in isolierten PowerShell-Prozessen
mit gemockten Geraetedaten ausgefuehrt, um echte Intune-STDOUT-/Exit-Vertraege zu
pruefen. Liegt die aktuelle Version in `dist/`, werden auch alle Asset-Checksums,
entschluesselte Paketquellen und exakten Skript-Bytes gegen die Quellen geprueft.
Der GitHub-Workflow mit Leserechten prueft Tests und einen frischen
Paket-Build; er fuehrt kein Deployment und keine Release-Publikation aus.
Der Build prueft das offizielle Tool, erzeugt eigenstaendige
Intune-Skripte und prueft Container, MAC, entschluesselten SHA-256/Size,
Datei-Allowlist und alle Source-Hashes. Der Bericht enthaelt keine privaten
Pfade oder Encryption-Keys.

Veroeffentlichte Versionsordner sind unveraenderlich. Fuer einen Rebuild:

```powershell
.\Critical-DotNet-Updates\Build-CriticalDotNet.ps1 -AcceptMicrosoftToolLicense -OutputRoot "$env:TEMP\CriticalDotNet-Rebuild"
```

Microsoft verschluesselt mit Zufallswerten: gleiche Quellen ergeben nicht
denselben Paket-Hash. Reproduzierbarkeit ueber entschluesselte Source-Hashes,
Asset-Integritaet ueber den veroeffentlichten SHA-256 pruefen.
Bei Aenderungen App-Version und Checkliste gemeinsam erhoehen, beide Sprachen
und Changelog aktualisieren, Tests/Build durchfuehren und ein neues
`critical-dotnet-v<version>`-Release veroeffentlichen.
Bei Intune-Supersedence **Vorherige Version deinstallieren = Nein**.

Kein automatisches Uninstall, Patch-Rollback oder Browser-Backup/Import.
Zur Recovery nur die konkrete App-Zuweisung entfernen/pausieren, Fehler
untersuchen, installierte Sicherheitsupdates erhalten und Voraussetzungen
korrigieren oder eine neue verifizierte Version liefern. Keine Logs/State
loeschen, um einen vermeintlichen Erfolg herzustellen.

Initiale Validierung: Offline-Tests und echte Paketinhalt-Pruefung.
Native MSU-Installation, Post-Reboot-Nachweis und Tenant-App-Deployment: **NOT_RUN**.
Vor Produktionsrollout einen separat freigegebenen Wegwerf-Pilotclient testen.

## Microsoft-Quellen

- [.NET-Release-Notes](https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update)
- [Security-Guidance vom 11. Dezember](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/)
- [Win32-App-Einrichtung](https://learn.microsoft.com/en-us/intune/app-management/deployment/add-win32)
- [Grace-Period-Einschraenkungen](https://learn.microsoft.com/en-us/intune/app-management/deployment/win32#set-win32-app-availability-and-notifications)
