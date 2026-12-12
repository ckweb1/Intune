#Requires -Version 5.1
<#
.SYNOPSIS
Install only the pinned current .NET Framework security update on supported Windows clients.
.DESCRIPTION
Run as SYSTEM through Intune. Downloads the applicable official MSU, verifies
its pinned digest, then uses native WUSA signature and applicability validation.
Does not modify update rings, enable frameworks, schedule tasks or restart Windows.
Intune must map 3010 to Hard reboot and apply the documented 1440-minute grace.
Logs and versioned state are under ProgramData\IntuneCriticalDotNet.
.PARAMETER Uninstall
Refuse security-patch removal with a logged failure; no rollback is implemented.
#>
[CmdletBinding()]
param([switch]$Uninstall)

. (Join-Path $PSScriptRoot 'Common.ps1')
Initialize-CriticalDotNet -ManifestJson (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'app.json') -Raw)

function Get-CriticalDotNetInstallResult {
    param([long]$ExitCode)
    $code = $ExitCode -band 0xffffffffL
    switch ($code) {
        0 { return 'Installed' }
        3010 { return 'RestartRequired' }
        2359302 { return 'AlreadyInstalled' }
        1618 { return 'Retry' }
        default { throw ('WUSA_FAILED 0x{0:X8}; non-applicability, ESU and prerequisite failures are not success.' -f $code) }
    }
}

function Receive-CriticalDotNetPackage {
    param([Parameter(Mandatory = $true)]$Package, [Parameter(Mandatory = $true)][string]$Path)
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $request = [Net.HttpWebRequest]::Create($Package.url)
    $request.AllowAutoRedirect = $false
    $request.Timeout = 300000
    $request.ReadWriteTimeout = 300000
    $response = $null
    $inputStream = $null
    $outputStream = $null
    $watch = [Diagnostics.Stopwatch]::StartNew()
    try {
        $response = $request.GetResponse()
        if ([int]$response.StatusCode -ne 200 -or $response.ContentLength -gt 268435456) {
            throw 'Unexpected MSU response, redirect or content length.'
        }
        $inputStream = $response.GetResponseStream()
        $outputStream = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        $buffer = New-Object byte[] 65536
        $total = 0L
        while ($true) {
            $remaining = 300000 - $watch.Elapsed.TotalMilliseconds
            if ($remaining -le 0 -or -not $inputStream.CanTimeout) { throw 'MSU download cannot remain within its five-minute deadline.' }
            $inputStream.ReadTimeout = [Math]::Max(1, [int]$remaining)
            $read = $inputStream.Read($buffer, 0, $buffer.Length)
            if ($read -eq 0) { break }
            $total += $read
            if ($total -gt 268435456 -or $watch.Elapsed.TotalSeconds -gt 300) {
                throw 'MSU download exceeded its 256 MiB or five-minute bound.'
            }
            $outputStream.Write($buffer, 0, $read)
        }
        if ($response.ContentLength -ge 0 -and $total -ne $response.ContentLength) { throw 'MSU response is truncated.' }
    } finally {
        if ($null -ne $outputStream) { $outputStream.Dispose() }
        if ($null -ne $inputStream) { $inputStream.Dispose() }
        if ($null -ne $response) { $response.Close() }
        $watch.Stop()
    }
    Assert-CriticalDotNetHash -Path $Path -Package $Package
}

function Invoke-CriticalDotNetNativeInstall {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][ref]$NativeProcess)
    $NativeProcess.Value = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\wusa.exe') -ArgumentList ('"{0}" /quiet /norestart' -f $Path) -PassThru
    $process = $NativeProcess.Value
    if (-not $process.WaitForExit(900000)) {
        Write-CriticalDotNetLog -Severity 2 -Message 'WUSA_TIMEOUT_UNVERIFIED; servicing is still running and was NOT terminated. Intune retry required.'
        return [pscustomobject]@{ Result = 'Retry'; ExitCode = 1618; StillRunning = $true }
    }
    $process.Refresh()
    $code = [long]$process.ExitCode -band 0xffffffffL
    [pscustomobject]@{ Result = Get-CriticalDotNetInstallResult $code; ExitCode = $code; StillRunning = $false }
}

function Assert-CriticalDotNetElevation {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'SYSTEM or an elevated administrator is required.' }
}

function Clear-CriticalDotNetDownloads {
    if (@(Get-CimInstance -ClassName Win32_Process -Filter "Name='wusa.exe'").Count -gt 0) {
        Write-CriticalDotNetLog -Severity 2 -Message 'WUSA is running; retained downloads are not deleted.'
        return
    }
    foreach ($file in Get-ChildItem -LiteralPath $script:CriticalRoot -File -Filter 'KB*.msu') {
        if ($file.Name -match '^KB\d{7}-(x86|x64|arm64)-[0-9a-f-]{36}\.msu$' -and
            -not ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            Remove-Item -LiteralPath $file.FullName -Force
        }
    }
}

function Invoke-CriticalDotNetInstall {
    Initialize-CriticalDotNetLog -Component Install
    Assert-CriticalDotNetElevation
    if ($Uninstall) { throw 'UNINSTALL_UNSUPPORTED; no Microsoft security update or installed state removed. Remove the Intune assignment instead.' }
    $plan = Get-CriticalDotNetPlan (Get-CriticalDotNetDevice)
    Clear-CriticalDotNetDownloads
    $assessment = Get-CriticalDotNetAssessment -Plan $plan
    $state = Get-CriticalDotNetState
    Write-CriticalDotNetLog ("TARGET Build={0}; NativeArchitecture={1}; KB{2}; ExactKBRegistered={3}; FixOnDisk={4}; RebootPending={5}." -f
        $plan.Device.Build, $plan.Device.Architecture, $plan.Package.kb, $assessment.ExactKBRegistered, $assessment.FixOnDisk, $assessment.RebootPending)
    foreach ($file in $assessment.Files) {
        Write-CriticalDotNetLog ("FILE {0}; Version={1}; Minimum={2}; MeetsBaseline={3}." -f $file.Component, $file.Version, $file.Minimum, $file.MeetsBaseline)
    }
    $detection = Get-CriticalDotNetDetection -Plan $plan -Assessment $assessment -State $state
    if ($detection -eq 'StagedRestartRequiredUnverified') {
        Write-CriticalDotNetLog -Severity 2 -Message 'STAGED_RESTART_REQUIRED_UNVERIFIED; preserve existing stage record; no repeated installation.'
        return 3010
    }
    if ($assessment.FixOnDisk) {
        $restart = ($assessment.RebootPending -or $detection -eq 'FixOnDiskRestartPending')
        $status = if ($restart) { 'RestartRequired' } else { 'FixOnDisk' }
        if ($null -eq $state -or [version]$state.AppVersion -le [version]$script:CriticalManifest.appVersion) {
            Save-CriticalDotNetState -Plan $plan -Assessment $assessment -Status $status -RequiresRestart $restart
        } else { Write-CriticalDotNetLog 'Newer app state preserved; no app-version downgrade.' }
        Write-CriticalDotNetLog "$status; files meet the security baseline; no download or downgrade. Runtime protection is not attested."
        if ($restart) { return 3010 }
        return 0
    }
    if ($assessment.ExactKBRegistered -and $assessment.RebootPending) {
        Save-CriticalDotNetState -Plan $plan -Assessment $assessment -Status RestartRequiredUnverified -RequiresRestart $true
        Write-CriticalDotNetLog -Severity 2 -Message 'Exact KB registered, but file verification is pending; Intune must enforce the restart.'
        return 3010
    }
    if (@(Get-CimInstance -ClassName Win32_Process -Filter "Name='wusa.exe'").Count -gt 0) {
        Write-CriticalDotNetLog -Severity 2 -Message 'SERVICING_BUSY; no package downloaded or started; Intune retry required.'
        return 1618
    }
    $path = Join-Path $script:CriticalRoot ("KB{0}-{1}-{2}.msu" -f $plan.Package.kb, $plan.Device.Architecture, [guid]::NewGuid())
    $native = $null
    $process = $null
    try {
        Write-CriticalDotNetLog "DOWNLOAD KB$($plan.Package.kb); pinned $($plan.Package.algorithm) integrity; native WUSA validates publisher and applicability."
        Receive-CriticalDotNetPackage -Package $plan.Package -Path $path
        $native = Invoke-CriticalDotNetNativeInstall -Path $path -NativeProcess ([ref]$process)
        Write-CriticalDotNetLog ("WUSA Result={0}; NativeExitCode={1}; StillRunning={2}." -f $native.Result, $native.ExitCode, $native.StillRunning)
        if ($native.Result -eq 'Retry') { return 1618 }
        $assessment = Get-CriticalDotNetAssessment -Plan $plan
        $restart = ($native.Result -eq 'RestartRequired' -or $assessment.RebootPending)
        if (-not $assessment.FixOnDisk -and $native.Result -ne 'RestartRequired' -and
            -not ($assessment.ExactKBRegistered -and $assessment.RebootPending)) {
            throw "INSTALLATION_UNVERIFIED KB$($plan.Package.kb); native completion is not proof of the security file baseline."
        }
        $status = if (-not $assessment.FixOnDisk) { 'RestartRequiredUnverified' } elseif ($restart) { 'RestartRequired' } else { 'FixOnDisk' }
        Save-CriticalDotNetState -Plan $plan -Assessment $assessment -Status $status -NativeExitCode $native.ExitCode -RequiresRestart $restart
        Write-CriticalDotNetLog "$status; validate file evidence again after a full restart; no runtime-protection claim."
        if ($restart) { return 3010 }
        return 0
    } finally {
        if (($null -eq $process -or $process.HasExited) -and (Test-Path -LiteralPath $path)) {
            Remove-Item -LiteralPath $path -Force
        }
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    try { $code = Invoke-CriticalDotNetInstall; exit $code }
    catch { Write-CriticalDotNetFailure -Message $_.Exception.Message; exit 1 }
}
