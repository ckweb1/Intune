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
