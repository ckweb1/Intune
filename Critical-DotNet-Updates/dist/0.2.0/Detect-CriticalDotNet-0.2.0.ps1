#Requires -Version 5.1
[CmdletBinding()]
param()

#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:CriticalManifest = $null
$script:CriticalRoot = $null
$script:CriticalLogPath = $null

function Initialize-CriticalDotNet {
    param([Parameter(Mandatory = $true)][string]$ManifestJson)
    if ($ManifestJson.Length -gt 65536) { throw 'Manifest exceeds 64 KiB.' }
    $manifest = $ManifestJson | ConvertFrom-Json
    if ($manifest.schemaVersion -ne 1 -or $manifest.appVersion -notmatch '^\d+\.\d+\.\d+$' -or
        $manifest.patchRelease -notmatch '^\d{4}-\d{2}-\d{2}$') {
        throw 'Unsupported manifest schema, app version or patch date.'
    }
    $null = [datetime]::ParseExact($manifest.patchRelease, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
    if (@($manifest.packages).Count -ne 11) { throw 'Expected the eleven verified package variants.' }
    $identities = @{}
    foreach ($package in $manifest.packages) {
        if ($package.kb -notin @('5137282', '5137299', '5137297', '5137288', '5137285') -or
            $package.architecture -notin @('x86', 'x64', 'arm64') -or
            $package.algorithm -notin @('SHA256', 'SHA1')) { throw 'Unverified package identity or hash algorithm.' }
        if (($package.kb -in @('5137282', '5137299', '5137297') -and $package.architecture -eq 'x86') -or
            ($package.kb -eq '5137285' -and $package.architecture -eq 'arm64')) { throw 'Unverified architecture/framework combination.' }
        $id = "$($package.kb)/$($package.architecture)"
        if ($identities.ContainsKey($id)) { throw "Duplicate package: $id." }
        $identities[$id] = $true
        $uri = [uri]$package.url
        if (-not $uri.IsAbsoluteUri -or $uri.Scheme -ne 'https' -or $uri.UserInfo -or $uri.Query -or $uri.Fragment -or
            $uri.Host -notin @('catalog.sf.dl.delivery.mp.microsoft.com', 'catalog.s.download.windowsupdate.com') -or
            $uri.AbsolutePath -notmatch ("-kb{0}-{1}-.*\.msu$" -f $package.kb, $package.architecture)) {
            throw "Unverified download location for $id."
        }
        $digest = [Convert]::FromBase64String($package.digest)
        $length = if ($package.algorithm -eq 'SHA256') { 32 } else { 20 }
        if ($digest.Length -ne $length -or
            ($package.algorithm -eq 'SHA1' -and $package.kb -notin @('5137288', '5137285'))) {
            throw "Invalid digest for $id."
        }
        $baseline = $manifest.fileBaselines.PSObject.Properties[$package.kb]
        if ($null -eq $baseline -or [version]$baseline.Value.framework4 -lt [version]'4.8.0.0') {
            throw "Missing verified file baseline for $id."
        }
        if ($package.kb -ne '5137297' -and [version]$baseline.Value.framework2 -lt [version]'2.0.50727.0') {
            throw "Missing .NET 3.5 file baseline for $id."
        }
    }
    $script:CriticalManifest = $manifest
}

function Get-CriticalDotNetPackage {
    param([int]$Build, [string]$Architecture, [int]$FrameworkRelease)
    switch ($Build) {
        19045 {
            if ($FrameworkRelease -ge 533320) { $kb = '5137285' }
            elseif ($FrameworkRelease -ge 528040) { $kb = '5137288' }
            else { throw 'An existing .NET Framework 4.8 or 4.8.1 installation is required.' }
        }
        { $_ -in 26100, 26200 } { $kb = '5137282' }
        26300 { $kb = '5137299' }
        28000 { $kb = '5137297' }
        default { throw "Unsupported Windows build $Build; no guessed package." }
    }
    if ($Build -ne 19045 -and $FrameworkRelease -lt 533320) {
        throw 'An existing .NET Framework 4.8.1 installation is required.'
    }
    $matches = @($script:CriticalManifest.packages | Where-Object {
        $_.kb -eq $kb -and $_.architecture -eq $Architecture
    })
    if ($matches.Count -ne 1) { throw "No verified package for KB$kb/$Architecture." }
    $matches[0]
}

function Get-CriticalDotNetDevice {
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        throw 'Run in 64-bit PowerShell on a 64-bit operating system.'
    }
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $build = [int](Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name CurrentBuildNumber)
    $native = Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -Name PROCESSOR_ARCHITECTURE
    switch ($native) {
        'AMD64' { $architecture = 'x64' }
        'ARM64' { $architecture = 'arm64' }
        'x86' { $architecture = 'x86' }
        default { throw 'Unrecognized native operating-system architecture.' }
    }
    $frameworkKey = 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full'
    $installed = $false
    $release = 0
    if (Test-Path -LiteralPath $frameworkKey) {
        $framework = Get-ItemProperty -LiteralPath $frameworkKey
        $installed = ($framework.Install -eq 1)
        if ($null -ne $framework.PSObject.Properties['Release']) { $release = [int]$framework.Release }
    }
    $net35 = $false
    foreach ($key in @('HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\NET Framework Setup\NDP\v3.5')) {
        if (Test-Path -LiteralPath $key) {
            $product = Get-ItemProperty -LiteralPath $key
            if ($null -ne $product.PSObject.Properties['Install'] -and $product.Install -eq 1) { $net35 = $true }
        }
    }
    [pscustomobject]@{
        ProductType = [int]$os.ProductType; Build = $build; Architecture = $architecture
        FrameworkInstalled = $installed; FrameworkRelease = $release; Net35Installed = $net35
        LastBootUtc = $os.LastBootUpTime.ToUniversalTime()
    }
}

function Get-CriticalDotNetPlan {
    param([Parameter(Mandatory = $true)]$Device)
    if ($Device.ProductType -ne 1) { throw 'Windows servers are not supported by this client package.' }
    if (-not $Device.FrameworkInstalled) { throw 'Full .NET Framework is absent; no framework will be installed.' }
    if ($Device.Build -eq 28000 -and $Device.Net35Installed) {
        throw 'Standalone .NET 3.5 on build 28000 needs separately verified KB5138063 handling; this app cannot fully remediate it.'
    }
    $package = Get-CriticalDotNetPackage $Device.Build $Device.Architecture $Device.FrameworkRelease
    [pscustomobject]@{
        Package = $package; Device = $Device
        Baseline = $script:CriticalManifest.fileBaselines.PSObject.Properties[$package.kb].Value
    }
}

function Get-CriticalDotNetFileEvidence {
    param([Parameter(Mandatory = $true)]$Plan)
    $folders = @('Framework')
    if ($Plan.Device.Architecture -ne 'x86') { $folders += 'Framework64' }
    $runtimes = @([pscustomobject]@{ Folder = 'v4.0.30319'; Minimum = $Plan.Baseline.framework4 })
    if ($Plan.Device.Net35Installed) {
        $runtimes += [pscustomobject]@{ Folder = 'v2.0.50727'; Minimum = $Plan.Baseline.framework2 }
    }
    foreach ($folder in $folders) {
        foreach ($runtime in $runtimes) {
            $path = Join-Path $env:SystemRoot ("Microsoft.NET\{0}\{1}\System.Web.dll" -f $folder, $runtime.Folder)
            $version = $null
            $meets = $false
            if (Test-Path -LiteralPath $path -PathType Leaf) {
                $info = [Diagnostics.FileVersionInfo]::GetVersionInfo($path)
                $version = [version]("{0}.{1}.{2}.{3}" -f $info.FileMajorPart, $info.FileMinorPart, $info.FileBuildPart, $info.FilePrivatePart)
                $minimum = [version]$runtime.Minimum
                $meets = ($version.Major -eq $minimum.Major -and $version.Minor -eq $minimum.Minor -and $version -ge $minimum)
            }
            [pscustomobject]@{
                Component = "$folder/$($runtime.Folder)/System.Web.dll"
                Version = if ($null -ne $version) { $version.ToString() } else { $null }
                Minimum = $runtime.Minimum; MeetsBaseline = $meets
            }
        }
    }
}

function Get-CriticalDotNetAssessment {
    param([Parameter(Mandatory = $true)]$Plan)
    $files = @(Get-CriticalDotNetFileEvidence -Plan $Plan)
    $registered = @(Get-HotFix | Select-Object -ExpandProperty HotFixID) -contains ('KB' + $Plan.Package.kb)
    $pending = (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
        (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
    [pscustomobject]@{
        FixOnDisk = ($files.Count -gt 0 -and @($files | Where-Object { -not $_.MeetsBaseline }).Count -eq 0)
        ExactKBRegistered = $registered; RebootPending = $pending; Files = $files
    }
}

function Initialize-CriticalDotNetStorage {
    $root = Join-Path $env:ProgramData 'IntuneCriticalDotNet'
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $administrators = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $system = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
    $acl.SetOwner($administrators)
    foreach ($sid in @($administrators, $system)) {
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    $null = [IO.Directory]::CreateDirectory($root, $acl)
    $directory = Get-Item -LiteralPath $root -Force
    if ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'State directory must not be a reparse point.' }
    $existingAcl = Get-Acl -LiteralPath $root
    $owner = $existingAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -notin @('S-1-5-32-544', 'S-1-5-18')) { throw 'State directory is not owned by Administrators or SYSTEM.' }
    foreach ($access in $existingAcl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        $writeMask = [Security.AccessControl.FileSystemRights]::Write -bor
            [Security.AccessControl.FileSystemRights]::Delete -bor
            [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
            [Security.AccessControl.FileSystemRights]::TakeOwnership
        if ($access.AccessControlType -eq 'Allow' -and ($access.FileSystemRights -band $writeMask) -and
            $access.IdentityReference.Value -notin @('S-1-5-32-544', 'S-1-5-18')) {
            throw 'State directory grants write access to an untrusted identity.'
        }
    }
    $script:CriticalRoot = $root
}

function Initialize-CriticalDotNetLog {
    param([ValidateSet('Install', 'Detect', 'Require')][string]$Component)
    Initialize-CriticalDotNetStorage
    $script:CriticalLogPath = Join-Path $script:CriticalRoot "$Component.log"
    Write-CriticalDotNetLog "START AppVersion=$($script:CriticalManifest.appVersion); PatchRelease=$($script:CriticalManifest.patchRelease); UTC."
}

function Write-CriticalDotNetLog {
    param([Parameter(Mandatory = $true)][string]$Message, [ValidateRange(1, 3)][int]$Severity = 1)
    if (-not $script:CriticalLogPath) { throw 'CMTrace logging is not initialized.' }
    if (Test-Path -LiteralPath $script:CriticalLogPath) {
        $item = Get-Item -LiteralPath $script:CriticalLogPath -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Log must not be a reparse point.' }
        if ($item.Length -ge 1048576) {
            $old = [IO.Path]::ChangeExtension($script:CriticalLogPath, '.lo_')
            if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Force }
            Move-Item -LiteralPath $script:CriticalLogPath -Destination $old
        }
    }
    $safe = ($Message -replace '[\r\n]+', ' ').Replace(']LOG]!>', ']LOG] !>')
    if ($safe.Length -gt 2048) { $safe = $safe.Substring(0, 2048) }
    $utc = [datetime]::UtcNow
    $line = '<![LOG[{0}]LOG]!><time="{1}+000" date="{2}" component="CriticalDotNet" context="" type="{3}" thread="{4}" file="">' -f
        $safe, $utc.ToString('HH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture),
        $utc.ToString('MM-dd-yyyy', [Globalization.CultureInfo]::InvariantCulture), $Severity, $PID
    [IO.File]::AppendAllText($script:CriticalLogPath, $line + [Environment]::NewLine, (New-Object Text.UTF8Encoding($true)))
}

function Write-CriticalDotNetFailure {
    param([Parameter(Mandatory = $true)][string]$Message)
    if ($script:CriticalLogPath) {
        try { Write-CriticalDotNetLog -Message $Message -Severity 3 }
        catch { Write-Error -ErrorAction Continue ("LOG_WRITE_FAILED: " + $_.Exception.Message) }
    }
    Write-Error -ErrorAction Continue ("CRITICAL_DOTNET_FAILED: " + $Message)
}

function Assert-CriticalDotNetHash {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)]$Package)
    $file = Get-Item -LiteralPath $Path
    if ($file.Length -le 0 -or $file.Length -gt 268435456) { throw 'MSU is empty or exceeds 256 MiB.' }
    $expected = [BitConverter]::ToString([Convert]::FromBase64String($Package.digest)).Replace('-', '')
    $actual = (Get-FileHash -LiteralPath $Path -Algorithm $Package.algorithm).Hash
    if ($actual -ne $expected) { throw "INTEGRITY_FAILED KB$($Package.kb); installation blocked." }
}

function Save-CriticalDotNetState {
    param([Parameter(Mandatory = $true)]$Plan, [Parameter(Mandatory = $true)]$Assessment,
        [Parameter(Mandatory = $true)][string]$Status, [long]$NativeExitCode = 0, [bool]$RequiresRestart = $false)
    $state = [ordered]@{
        SchemaVersion = 1; AppVersion = $script:CriticalManifest.appVersion
        PatchRelease = $script:CriticalManifest.patchRelease; KB = $Plan.Package.kb
        Status = $Status; NativeExitCode = $NativeExitCode; RequiresRestart = $RequiresRestart
        RecordedUtc = [datetime]::UtcNow.ToString('o'); LastBootUtc = $Plan.Device.LastBootUtc.ToString('o')
        FixOnDisk = $Assessment.FixOnDisk; ExactKBRegistered = $Assessment.ExactKBRegistered
        RebootPending = $Assessment.RebootPending; Files = @($Assessment.Files)
    }
    $path = Join-Path $script:CriticalRoot 'state.json'
    if ((Test-Path -LiteralPath $path) -and ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'State file must not be a reparse point.'
    }
    $temporary = Join-Path $script:CriticalRoot ("state-{0}.tmp" -f [guid]::NewGuid())
    try {
        [IO.File]::WriteAllText($temporary, ($state | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false)))
        if (Test-Path -LiteralPath $path) { [IO.File]::Replace($temporary, $path, [NullString]::Value) }
        else { [IO.File]::Move($temporary, $path) }
    } finally {
        if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Force }
    }
}

function Get-CriticalDotNetState {
    $path = Join-Path $script:CriticalRoot 'state.json'
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    $file = Get-Item -LiteralPath $path -Force
    if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $file.Length -gt 65536) {
        throw 'State file is untrusted or exceeds 64 KiB.'
    }
    $state = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
    if ($state.SchemaVersion -ne 1 -or $state.AppVersion -notmatch '^\d+\.\d+\.\d+$' -or
        $state.KB -notmatch '^\d{7}$' -or $state.RequiresRestart -isnot [bool] -or
        $state.Status -notin @('FixOnDisk', 'RestartRequired', 'RestartRequiredUnverified')) {
        throw 'Unsupported or corrupt installed-state record.'
    }
    $null = [datetime]::ParseExact($state.LastBootUtc, 'o', [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::RoundtripKind)
    $state
}

function Get-CriticalDotNetDetection {
    param([Parameter(Mandatory = $true)]$Plan, [Parameter(Mandatory = $true)]$Assessment, $State)
    if ($null -eq $State -or
        [version]$State.AppVersion -lt [version]$script:CriticalManifest.appVersion) { return 'NotDetected' }
    $boot = [datetime]::ParseExact($State.LastBootUtc, 'o', [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::RoundtripKind)
    $sameBoot = ($boot.ToUniversalTime().Ticks -eq $Plan.Device.LastBootUtc.ToUniversalTime().Ticks)
    if ($Assessment.FixOnDisk) {
        if ($Assessment.RebootPending -or ($State.RequiresRestart -and $sameBoot)) { return 'FixOnDiskRestartPending' }
        return 'FixOnDisk'
    }
    if ($State.KB -eq $Plan.Package.kb -and $State.RequiresRestart -and $sameBoot -and
        ($State.NativeExitCode -eq 3010 -or ($Assessment.ExactKBRegistered -and $Assessment.RebootPending))) {
        return 'StagedRestartRequiredUnverified'
    }
    'NotDetected'
}

Initialize-CriticalDotNet -ManifestJson @'
{
  "schemaVersion": 1,
  "appVersion": "0.2.0",
  "patchRelease": "2026-12-08",
  "vulnerability": "CVE-2026-142748",
  "releaseNotes": "https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update",
  "fileBaselines": {
    "5137282": { "framework4": "4.8.9366.0", "framework2": "2.0.50727.9192", "source": "https://download.microsoft.com/download/2a8de26d-d20b-44d1-a339-5bace63fc0ca/5137282.csv" },
    "5137299": { "framework4": "4.8.10011.0", "framework2": "2.0.50727.9192", "source": "https://download.microsoft.com/download/2a8de26d-d20b-44d1-a339-5bace63fc0ca/5137299.csv" },
    "5137297": { "framework4": "4.8.9366.0", "framework2": null, "source": "https://download.microsoft.com/download/2a8de26d-d20b-44d1-a339-5bace63fc0ca/5137297.csv" },
    "5137288": { "framework4": "4.8.4813.0", "framework2": "2.0.50727.9192", "source": "https://download.microsoft.com/download/3cfba4bf-ba2f-460c-9a13-737c6a7ea436/5137288.csv" },
    "5137285": { "framework4": "4.8.9366.0", "framework2": "2.0.50727.9192", "source": "https://download.microsoft.com/download/2a8de26d-d20b-44d1-a339-5bace63fc0ca/5137285.csv" }
  },
  "packages": [
    { "kb": "5137282", "architecture": "arm64", "algorithm": "SHA256", "digest": "1OBSH4grErLR1wgsILc6NwooGkxLqbBZee4G0zuZn60=", "url": "https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/877ca440-6a84-4758-85a8-c69169e0367c/public/windows11.0-kb5137282-arm64-ndp481_7f671204c0ce746532698d7c043c2101f7aa6872.msu" },
    { "kb": "5137282", "architecture": "x64", "algorithm": "SHA256", "digest": "Q1ediJcY/QeoUMn8iWqg7BRtkQCicW1Roq416CPtdMA=", "url": "https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/940be41d-b818-4d89-8567-4d27a94b54c4/public/windows11.0-kb5137282-x64-ndp481_bbcebf76a7279994641423104869a95bfff81be6.msu" },
    { "kb": "5137299", "architecture": "arm64", "algorithm": "SHA256", "digest": "iFxAIY2ry8IqqbuOIkzAYlj/B3d17mihsWEKk42xewY=", "url": "https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/a1a03745-346a-44b9-b2c6-40b0eff07c0b/public/windows11.0-kb5137299-arm64-ndp481_393b40fa7f421744e436747fb40051350a058eb9.msu" },
    { "kb": "5137299", "architecture": "x64", "algorithm": "SHA256", "digest": "ziS6lgDyy+gOz7d/Yres4Z9ltfpK/IwLk8JpCXFvsRE=", "url": "https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/51f1bd05-8077-4c13-910d-ec8425783132/public/windows11.0-kb5137299-x64-ndp481_39076c826f79cf5f914c7765254f17ee244de294.msu" },
    { "kb": "5137297", "architecture": "arm64", "algorithm": "SHA256", "digest": "joProty2A5Tq8ISt/n5v8FNb2m5f1kiBzGbODpvso+Q=", "url": "https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/cf4f5fbf-0c2b-49b7-855d-afc7a61b9f38/public/windows11.0-kb5137297-arm64-ndp481_2a51c895997136d520eda475831d382a5b69bcb2.msu" },
    { "kb": "5137297", "architecture": "x64", "algorithm": "SHA256", "digest": "baAzL/Pl2mQxtldPMYfrfctUaQ+P8jvuRMDFT2TBwXI=", "url": "https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/5ac98e57-2fa4-4ef2-a4f8-cd077bff35c3/public/windows11.0-kb5137297-x64-ndp481_c80237d04a5b3b1dd9ca6b962f0ce8dbe9594d82.msu" },
    { "kb": "5137288", "architecture": "x64", "algorithm": "SHA1", "digest": "9fQj2z/M45hbpQm7gvSJu/vO4Ds=", "url": "https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5137288-x64-ndp48_f5f423db3fcce3985ba509bb82f489bbfbcee03b.msu" },
    { "kb": "5137288", "architecture": "arm64", "algorithm": "SHA1", "digest": "EU8O/bMVk55jRDataNR3rnwyXRs=", "url": "https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5137288-arm64-ndp48_114f0efdb315939e634436ad68d477ae7c325d1b.msu" },
    { "kb": "5137288", "architecture": "x86", "algorithm": "SHA1", "digest": "U5jJtARGmZ97FyU+6x/Z5b1cZP8=", "url": "https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5137288-x86-ndp48_5398c9b40446999f7b17253eeb1fd9e5bd5c64ff.msu" },
    { "kb": "5137285", "architecture": "x64", "algorithm": "SHA1", "digest": "7EJO6q1UFncAwJz1Ljue2hMR60E=", "url": "https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5137285-x64-ndp481_ec424eeaad54167700c09cf52e3b9eda1311eb41.msu" },
    { "kb": "5137285", "architecture": "x86", "algorithm": "SHA1", "digest": "/MQQlCTXOp02VANHYBYruT2avgI=", "url": "https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5137285-x86-ndp481_fcc4109424d73a9d3654034760162bb93d9abe02.msu" }
  ]
}
'@

try {
    Initialize-CriticalDotNetLog -Component Detect
    $plan = Get-CriticalDotNetPlan (Get-CriticalDotNetDevice)
    $assessment = Get-CriticalDotNetAssessment -Plan $plan
    $result = Get-CriticalDotNetDetection -Plan $plan -Assessment $assessment -State (Get-CriticalDotNetState)
    Write-CriticalDotNetLog "DETECTION $result; KB$($plan.Package.kb); AppVersion=$($script:CriticalManifest.appVersion); runtime protection is not attested."
    if ($result -eq 'NotDetected') { exit 1 }
    Write-Output "$result; AppVersion=$($script:CriticalManifest.appVersion); KB$($plan.Package.kb)"
    exit 0
} catch {
    Write-CriticalDotNetFailure -Message $_.Exception.Message
    exit 1
}
