#requires -Version 5.1
[CmdletBinding()]
param([switch]$DetectOnly)

$ErrorActionPreference = 'Stop'

function Get-CriticalDotNetPackage {
    param([int]$Build, [string]$Architecture, [int]$FrameworkRelease)

    switch ($Build) {
        19045 {
            if ($FrameworkRelease -ge 533320) { $kb = '5137285' }
            elseif ($FrameworkRelease -ge 528040) { $kb = '5137288' }
            else { throw 'Windows 10 requires an existing .NET Framework 4.8 or 4.8.1 installation.' }
        }
        { $_ -in 26100, 26200 } { $kb = '5137282' }
        26300 { $kb = '5137299' }
        28000 { $kb = '5137297' }
        default { throw "Unsupported Windows build $Build. No guessed package will be installed." }
    }
    if ($Build -ne 19045 -and $FrameworkRelease -lt 533320) {
        throw 'Expected existing .NET Framework 4.8.1 was not detected.'
    }

    # Hashes and URLs are pinned to Microsoft's December 8, 2026 Update Catalog.
    # The catalog publishes SHA-1 only for these Windows 10 MSUs; WUSA still verifies publisher signatures.
    $manifest = @'
KB,Architecture,Algorithm,Digest,Url
5137282,arm64,SHA256,1OBSH4grErLR1wgsILc6NwooGkxLqbBZee4G0zuZn60=,https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/877ca440-6a84-4758-85a8-c69169e0367c/public/windows11.0-kb5137282-arm64-ndp481_7f671204c0ce746532698d7c043c2101f7aa6872.msu
5137282,x64,SHA256,Q1ediJcY/QeoUMn8iWqg7BRtkQCicW1Roq416CPtdMA=,https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/940be41d-b818-4d89-8567-4d27a94b54c4/public/windows11.0-kb5137282-x64-ndp481_bbcebf76a7279994641423104869a95bfff81be6.msu
5137299,arm64,SHA256,iFxAIY2ry8IqqbuOIkzAYlj/B3d17mihsWEKk42xewY=,https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/a1a03745-346a-44b9-b2c6-40b0eff07c0b/public/windows11.0-kb5137299-arm64-ndp481_393b40fa7f421744e436747fb40051350a058eb9.msu
5137299,x64,SHA256,ziS6lgDyy+gOz7d/Yres4Z9ltfpK/IwLk8JpCXFvsRE=,https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/51f1bd05-8077-4c13-910d-ec8425783132/public/windows11.0-kb5137299-x64-ndp481_39076c826f79cf5f914c7765254f17ee244de294.msu
5137297,arm64,SHA256,joProty2A5Tq8ISt/n5v8FNb2m5f1kiBzGbODpvso+Q=,https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/cf4f5fbf-0c2b-49b7-855d-afc7a61b9f38/public/windows11.0-kb5137297-arm64-ndp481_2a51c895997136d520eda475831d382a5b69bcb2.msu
5137297,x64,SHA256,baAzL/Pl2mQxtldPMYfrfctUaQ+P8jvuRMDFT2TBwXI=,https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/5ac98e57-2fa4-4ef2-a4f8-cd077bff35c3/public/windows11.0-kb5137297-x64-ndp481_c80237d04a5b3b1dd9ca6b962f0ce8dbe9594d82.msu
5137288,x64,SHA1,9fQj2z/M45hbpQm7gvSJu/vO4Ds=,https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5137288-x64-ndp48_f5f423db3fcce3985ba509bb82f489bbfbcee03b.msu
5137288,arm64,SHA1,EU8O/bMVk55jRDataNR3rnwyXRs=,https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5137288-arm64-ndp48_114f0efdb315939e634436ad68d477ae7c325d1b.msu
5137288,x86,SHA1,U5jJtARGmZ97FyU+6x/Z5b1cZP8=,https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5137288-x86-ndp48_5398c9b40446999f7b17253eeb1fd9e5bd5c64ff.msu
5137285,x64,SHA1,7EJO6q1UFncAwJz1Ljue2hMR60E=,https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5137285-x64-ndp481_ec424eeaad54167700c09cf52e3b9eda1311eb41.msu
5137285,x86,SHA1,/MQQlCTXOp02VANHYBYruT2avgI=,https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5137285-x86-ndp481_fcc4109424d73a9d3654034760162bb93d9abe02.msu
'@ | ConvertFrom-Csv
    $matches = @($manifest | Where-Object { $_.KB -eq $kb -and $_.Architecture -eq $Architecture })
    if ($matches.Count -ne 1) {
        throw "No uniquely verified package for KB$kb / $Architecture."
    }
    return $matches[0]
}

function Assert-CriticalDotNetHash {
    param([string]$Path, $Package)
    $expected = [BitConverter]::ToString([Convert]::FromBase64String($Package.Digest)).Replace('-', '')
    $actual = (Get-FileHash -LiteralPath $Path -Algorithm $Package.Algorithm).Hash
    if ($actual -ne $expected) { throw "Integrity verification failed for KB$($Package.KB). Installation blocked." }
}

function Get-CriticalDotNetInstallResult {
    param([long]$ExitCode)
    $code = $ExitCode -band 0xffffffffL
    switch ($code) {
        0 { return 'Installed' }
        3010 { return 'InstalledRestartRequired' }
        2359302 { return 'AlreadyInstalled' }
        default { throw ('WUSA failed with 0x{0:X8}. Not-applicable, missing ESU/prerequisites and busy servicing are NOT installation success.' -f $code) }
    }
}

function Set-CriticalDotNetRestart {
    param([datetime]$InstalledAtUtc)
    $name = 'Intune-CriticalDotNet-202612-Restart'
    $at = $InstalledAtUtc.ToUniversalTime().AddDays(1).AddMinutes(-10)
    $existing = @(Get-ScheduledTask -TaskPath '\' | Where-Object { $_.TaskName -eq $name })
    if ($existing.Count -gt 0) {
        $existingAt = [datetime]$existing[0].Triggers[0].StartBoundary
        if ($existingAt.ToUniversalTime() -le $at) { return }
    }
    $installed = $InstalledAtUtc.ToUniversalTime().ToString('o')
    $command = @'
$ErrorActionPreference = 'Stop'
$installed = [datetime]::Parse('__INSTALLED__', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
$boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime()
if ($boot -le $installed) {
    & "$env:SystemRoot\System32\shutdown.exe" /r /t 600 /d p:2:17 /c "Critical .NET security update: restart in 10 minutes. Save your work."
    if ($LASTEXITCODE -ne 0) { throw "Restart scheduling failed: $LASTEXITCODE" }
}
Unregister-ScheduledTask -TaskName 'Intune-CriticalDotNet-202612-Restart' -Confirm:$false
'@
    $command = $command.Replace('__INSTALLED__', $installed)
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument "-NoProfile -NonInteractive -EncodedCommand $encoded"
    $trigger = New-ScheduledTaskTrigger -Once -At $at.ToLocalTime()
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $name -Action $action -Trigger $trigger -Settings $settings -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
    Write-Output ('RESTART_DEADLINE_UTC=' + $InstalledAtUtc.ToUniversalTime().AddDays(1).ToString('o'))
}

function Invoke-CriticalDotNetUpdate {
    param([switch]$DetectOnly)
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        throw 'This script must run in a 64-bit PowerShell host on a 64-bit OS.'
    }
    $os = Get-CimInstance Win32_OperatingSystem
    if ($os.ProductType -ne 1) { throw 'Only Windows client operating systems are authorized.' }
    $build = [int](Get-ItemPropertyValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' CurrentBuildNumber)
    $native = Get-ItemPropertyValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' PROCESSOR_ARCHITECTURE
    switch ($native) {
        'AMD64' { $architecture = 'x64' }
        'ARM64' { $architecture = 'arm64' }
        'x86' { $architecture = 'x86' }
        default { throw "Unrecognized native architecture: $native" }
    }
    $framework = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full'
    if ($framework.Install -ne 1) { throw 'No existing full .NET Framework 4 installation was confirmed.' }
    $package = Get-CriticalDotNetPackage -Build $build -Architecture $architecture -FrameworkRelease $framework.Release
    $net35Installed = $false
    foreach ($key in @('HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\NET Framework Setup\NDP\v3.5')) {
        if (Test-Path -LiteralPath $key) {
            if ((Get-ItemProperty -LiteralPath $key).Install -eq 1) { $net35Installed = $true }
        }
    }
    $installed = @((Get-HotFix).HotFixID) -contains ('KB' + $package.KB)
    if ($DetectOnly) {
        [pscustomobject]@{
            Mode = 'DETECT_ONLY'; Build = $build; Architecture = $architecture
            KB = $package.KB; ExactKBRegistered = $installed
            StandaloneNet35RequiresSeparateHandling = ($build -eq 28000 -and $net35Installed)
        } | ConvertTo-Json -Compress
        return
    }
    $result = 'AlreadyInstalled'
    if (-not $installed) {
        $directory = Join-Path $env:ProgramData 'Microsoft\IntuneManagementExtension\CriticalDotNet-202612'
        New-Item -ItemType Directory -Path $directory -Force | Out-Null
        $path = Join-Path $directory ("KB{0}-{1}.msu" -f $package.KB, $architecture)
        $process = $null
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -UseBasicParsing -Uri $package.Url -OutFile $path -TimeoutSec 300
            Assert-CriticalDotNetHash -Path $path -Package $package
            $process = Start-Process -FilePath "$env:SystemRoot\System32\wusa.exe" -ArgumentList ('"{0}" /quiet /norestart' -f $path) -PassThru
            if (-not $process.WaitForExit(900000)) { throw 'WUSA exceeded 15 minutes. Servicing may still be running; it was NOT terminated.' }
            $result = Get-CriticalDotNetInstallResult -ExitCode $process.ExitCode
            if ($result -eq 'InstalledRestartRequired') {
                Set-CriticalDotNetRestart -InstalledAtUtc ([datetime]::UtcNow)
            }
            if ($result -ne 'AlreadyInstalled' -and @((Get-HotFix).HotFixID) -notcontains ('KB' + $package.KB)) {
                throw "WUSA completed, but KB$($package.KB) is not registered. Installation verification is incomplete."
            }
        }
        finally {
            if (($null -eq $process -or $process.HasExited) -and (Test-Path -LiteralPath $path)) {
                Remove-Item -LiteralPath $path -Force
            }
        }
    }
    $rebootPending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
        (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
    if ($result -eq 'InstalledRestartRequired' -or $rebootPending) {
        Set-CriticalDotNetRestart -InstalledAtUtc ([datetime]::UtcNow)
    }
    Write-Output ("KB{0}: {1}; rebootPending={2}. Runtime protection after a required reboot is not yet verified." -f $package.KB, $result, $rebootPending)
    if ($build -eq 28000 -and $net35Installed) {
        throw 'PARTIAL: standalone .NET Framework 3.5 is installed. KB5138063 needs separately verified installer applicability; no full-product replacement was attempted.'
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    try { Invoke-CriticalDotNetUpdate -DetectOnly:$DetectOnly }
    catch {
        Write-Error -ErrorAction Continue ("CRITICAL_DOTNET_FAILED: " + $_.Exception.Message)
        exit 1
    }
}
