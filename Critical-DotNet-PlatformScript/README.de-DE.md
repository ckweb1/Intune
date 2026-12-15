# Historisches .NET-Framework-Plattformskript

[English](README.md)

Dies ist das urspruengliche **Intune-Windows-Plattformskript** vom Dezember
2026, keine Win32-App. Die korrigierte Quelle und zehn synthetische Tests
werden ohne Verhaltensaenderung archiviert (ein nachgestelltes Leerzeichen wurde
entfernt). Diese Veroeffentlichung aendert oder verteilt
nichts in einem Tenant. Das Datum im Dateinamen bezeichnet den Patchstand,
keine automatisch fortgeschriebene Updatefreigabe.

Fuer neue Verteilungen ist die separat versionierte
[Win32-App](../Critical-DotNet-Updates/README.de-DE.md) mit Dateinachweisen,
begrenzten Logs sowie Erkennungs- und Voraussetzungsskripten vorgesehen.
Ihr unveraenderliches Paket 0.1.0 bleibt unberuehrt.

## Einrichtung und Verhalten

- `Install-CriticalDotNet-202612.ps1` als Windows-Plattformskript hochladen:
  angemeldete Benutzeranmeldedaten Nein, 64-Bit-PowerShell auf 64-Bit-Clients
  Ja, Signaturpruefung Nein fuer diese unsignierte historische Quelle.
  Jede Verteilung braucht eine eigene Tenant-Freigabe.
- Unterstuetzte Windows-Clients mit vorhandenem vollstaendigem .NET Framework
  sind Voraussetzung. Microsoft-URLs und Hashes sind auf den 8. Dezember 2026
  festgelegt. Windows 10 braucht passende ESU-/Servicing-Voraussetzungen;
  diese werden weder geliefert noch umgangen. Fehlende Frameworks, unbekannte
  Builds und nicht unterstuetzte Architekturen fuehren zum Fehler.
- `-DetectOnly` meldet Anwendbarkeit und exakte KB-Registrierung, ohne Download,
  Installation oder Neustartplanung. Eine registrierte KB allein beweist
  keinen aktuellen Sicherheitsdateistand.
- Die Installation laedt das passende Microsoft-MSU, prueft den Hash und
  verwendet WUSA `/quiet /norestart`. Fehler bleiben Fehler. Ein Timeout
  beendet das Servicing nicht und entfernt keine noch verwendete Nutzlast.
- **Anders als die Win32-App legt dieses Skript selbst eine SYSTEM-Aufgabe**
  namens `Intune-CriticalDotNet-202612-Restart` an, wenn ein Neustart erforderlich
  ist: zehn Minuten Warnung vor Ablauf eines Tages. Ein bereits erfolgter
  vollstaendiger Neustart verhindert den erneuten Neustart. Offlinegeraete
  koennen spaeter reagieren. Win32-Zuweisungsfristen greifen hier nicht.
- Update-Ringe bleiben unveraendert. Das separate Windows-/IIS-OOB,
  Featureaktivierung, Deinstallation und automatisches Rollback sind nicht
  enthalten.

## Grenzen und Wiederherstellung

Die historische Fassung liefert Ausgaben/Fehler fuer Intune, aber **keine
eigenen rotierenden Logs, keinen versionierten Zustand und keine
Win32-Erkennungslogik**. Eine bereits registrierte exakte KB verhindert eine
erneute Installation; neuere Updates werden nicht anhand von Sicherheitsdateien
bewertet. Erfolgreiche Ausfuehrung beweist weder Laufzeitschutz noch die
Abwesenheit einer Kompromittierung. Bei 3010 wird der Neustart vor einer
moeglicherweise verzoegerten KB-Registrierungspruefung geplant.

Eigenstaendiges .NET 3.5 auf Build 28000 braucht eine separate verifizierte
Behandlung. Nach Aktualisierung von .NET 4.8.1 kann deshalb ein Teilfehler
gemeldet werden; ein Ersatz des eigenstaendigen .NET 3.5 ist nicht implementiert.
Fuer diese Archivveroeffentlichung wurde kein neuer Updatecheck durchgefuehrt.

Synthetische Tests ersetzen keinen nativen Installations-/Neustartnachweis.
Private Intune-Ausfuehrungsberichte und den Servicingzustand nach vollstaendigem
Neustart pruefen. Backup/Import und automatisches Rollback fehlen.
Das Entfernen einer Plattformskript-Zuweisung entfernt weder eine bereits
angelegte Neustartaufgabe noch einen Microsoft-Patch. Aufgabenentfernung braucht
separate Freigabe. Plattformskript und Win32-App nicht parallel als konkurrierende
Neustartmechanismen denselben Geraeten zuweisen.

## Offlinepruefung

Mit vorhandenem Pester-3-kompatiblem Runner in Windows PowerShell:

```powershell
$result = Invoke-Pester -Script .\Critical-DotNet-PlatformScript\Install-CriticalDotNet-202612.Tests.ps1 -PassThru
if ($result.FailedCount -gt 0) { throw 'Platform-script tests failed.' }
```

Installer-, Netzwerk- und Aufgaben-Schreibzugriffe sind gemockt. Niemals Token,
Tenant-/Gruppen-/Geraete-IDs, private Exporte oder Produktionslogs committen.
