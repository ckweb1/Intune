#Requires -Version 5.1
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:passed = 0
$temporary = [IO.Path]::GetFullPath((Join-Path ([IO.Path]::GetTempPath()) ("CriticalDotNetTests-" + [guid]::NewGuid())))
$null = [IO.Directory]::CreateDirectory($temporary)
$manifestJson = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'src\app.json') -Raw
$appVersion = ($manifestJson | ConvertFrom-Json).appVersion

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}

function Assert-Throws {
    param([scriptblock]$Body)
    $threw = $false
    try { & $Body | Out-Null } catch { $threw = $true }
    if (-not $threw) { throw 'Expected a terminating failure.' }
}

function New-DeviceFixture {
    param([int]$Build = 26200, [string]$Architecture = 'x64', [int]$Release = 533320, [bool]$Net35 = $false)
    [pscustomobject]@{
        ProductType = 1; Build = $Build; Architecture = $Architecture
        FrameworkInstalled = $true; FrameworkRelease = $Release; Net35Installed = $Net35
        LastBootUtc = [datetime]'2026-12-12T00:00:00Z'
    }
}

function New-StateFixture {
    param([string]$Version = $appVersion, [bool]$Restart = $false, [long]$Code = 0)
    [pscustomobject]@{
        SchemaVersion = 1; AppVersion = $Version; PatchRelease = '2026-12-08'; KB = '5137282'
        Status = 'FixOnDisk'; NativeExitCode = $Code; RequiresRestart = $Restart
        LastBootUtc = ([datetime]'2026-12-12T00:00:00Z').ToString('o')
    }
}

function Invoke-Case {
    param([string]$Name, [scriptblock]$Body)
    . (Join-Path $PSScriptRoot 'src\Install.ps1')
    $script:CriticalRoot = $temporary
    $script:CriticalLogPath = Join-Path $temporary ("case-{0}.log" -f $script:passed)
    & $Body
    $script:passed++
    Write-Output "PASS: $Name"
}

try {
    foreach ($file in Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.ps1' -Recurse |
        Where-Object { $_.FullName -notmatch '\\(\.tools|\.work)\\' }) {
        $tokens = $null
        $errors = $null
        $null = [Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
        if ($errors.Count -gt 0) { throw ($errors | Out-String) }
    }
    Invoke-Case 'Existing Windows framework/build/architecture selects its verified package' {
        foreach ($sample in @(
            @(26100, 'arm64', 533320, '5137282'), @(26200, 'x64', 533320, '5137282'),
            @(26300, 'x64', 533320, '5137299'), @(28000, 'arm64', 533510, '5137297'),
            @(19045, 'x64', 528040, '5137288'), @(19045, 'x86', 533325, '5137285'))) {
            $package = Get-CriticalDotNetPackage $sample[0] $sample[1] $sample[2]
            Assert-True ($package.kb -eq $sample[3]) 'Wrong framework or Windows-release package.'
        }
        Assert-Throws { Get-CriticalDotNetPackage 22631 x64 533320 }
        Assert-Throws { Get-CriticalDotNetPackage 28000 x86 533510 }
        Assert-Throws { Get-CriticalDotNetPackage 19045 arm64 533325 }
        Assert-Throws { Get-CriticalDotNetPackage 26200 x64 528040 }
    }
    Invoke-Case 'Servers, missing frameworks and unsupported standalone .NET 3.5 fail closed' {
        $device = New-DeviceFixture
        $device.ProductType = 3
        Assert-Throws { Get-CriticalDotNetPlan $device }
        $device.ProductType = 1
        $device.FrameworkInstalled = $false
        Assert-Throws { Get-CriticalDotNetPlan $device }
        Assert-Throws { Get-CriticalDotNetPlan (New-DeviceFixture -Build 28000 -Architecture arm64 -Release 533510 -Net35 $true) }
    }
    Invoke-Case 'Manifest rejects duplicates, invalid dates, untrusted URLs and unsupported combinations' {
        $manifest = $manifestJson | ConvertFrom-Json
        $manifest.packages[1] = $manifest.packages[0]
        Assert-Throws { Initialize-CriticalDotNet ($manifest | ConvertTo-Json -Depth 6) }
        $manifest = $manifestJson | ConvertFrom-Json
        $manifest.packages[0].url = 'https://example.invalid/windows11.0-kb5137282-arm64-malicious.msu'
        Assert-Throws { Initialize-CriticalDotNet ($manifest | ConvertTo-Json -Depth 6) }
        $manifest = $manifestJson | ConvertFrom-Json
        $manifest.patchRelease = '2026-99-99'
        Assert-Throws { Initialize-CriticalDotNet ($manifest | ConvertTo-Json -Depth 6) }
        $manifest = $manifestJson | ConvertFrom-Json
        $manifest.packages[0].architecture = 'x86'
        Assert-Throws { Initialize-CriticalDotNet ($manifest | ConvertTo-Json -Depth 6) }
    }
    Invoke-Case 'Corrupted MSUs are blocked before native servicing' {
        $path = Join-Path $temporary 'synthetic.msu'
        [IO.File]::WriteAllText($path, 'synthetic verified payload')
        foreach ($algorithm in @('SHA256', 'SHA1')) {
            $hash = [Security.Cryptography.HashAlgorithm]::Create($algorithm)
            try { $digest = [Convert]::ToBase64String($hash.ComputeHash([IO.File]::ReadAllBytes($path))) }
            finally { $hash.Dispose() }
            $package = [pscustomobject]@{ kb = '5137282'; algorithm = $algorithm; digest = $digest }
            Assert-CriticalDotNetHash $path $package
            [IO.File]::AppendAllText($path, 'tampered')
            Assert-Throws { Assert-CriticalDotNetHash $path $package }
        }
    }
    Invoke-Case 'Native restart, installed, busy and failure results remain distinct' {
        Assert-True ((Get-CriticalDotNetInstallResult 3010) -eq 'RestartRequired') 'Restart result lost.'
        Assert-True ((Get-CriticalDotNetInstallResult 2359302) -eq 'AlreadyInstalled') 'Already-installed result lost.'
        Assert-True ((Get-CriticalDotNetInstallResult 1618) -eq 'Retry') 'Busy servicing must be non-success Intune retry.'
        Assert-Throws { Get-CriticalDotNetInstallResult 2149842967 }
        Assert-Throws { Get-CriticalDotNetInstallResult -2145124329 }
    }
    Invoke-Case 'Current or newer security files require a versioned app record, not just a marker' {
        $plan = Get-CriticalDotNetPlan (New-DeviceFixture)
        $assessment = [pscustomobject]@{ FixOnDisk = $true; ExactKBRegistered = $false; RebootPending = $false; Files = @() }
        Assert-True ((Get-CriticalDotNetDetection $plan $assessment $null) -eq 'NotDetected') 'Missing app execution record accepted.'
        Assert-True ((Get-CriticalDotNetDetection $plan $assessment (New-StateFixture)) -eq 'FixOnDisk') 'Superseding security files not accepted.'
        Assert-True ((Get-CriticalDotNetDetection $plan $assessment (New-StateFixture -Version '0.0.9')) -eq 'NotDetected') 'Older helper version accepted.'
        $assessment.FixOnDisk = $false
        Assert-True ((Get-CriticalDotNetDetection $plan $assessment (New-StateFixture)) -eq 'NotDetected') 'Marker alone accepted without files or native staging.'
    }
    Invoke-Case 'Missing x86/native or enabled .NET 3.5 file evidence prevents a full disk-baseline claim' {
        $plan = Get-CriticalDotNetPlan (New-DeviceFixture -Net35 $true)
        function Get-CriticalDotNetFileEvidence {
            param($Plan)
            [pscustomobject]@{ Component = 'Framework/v4.0.30319/System.Web.dll'; Version = '4.8.9366.0'; Minimum = '4.8.9366.0'; MeetsBaseline = $true }
            [pscustomobject]@{ Component = 'Framework64/v2.0.50727/System.Web.dll'; Version = $null; Minimum = '2.0.50727.9192'; MeetsBaseline = $false }
        }
        function Get-HotFix { @() }
        function Test-Path { param($LiteralPath) $false }
        $assessment = Get-CriticalDotNetAssessment $plan
        Assert-True (-not $assessment.FixOnDisk -and -not $assessment.ExactKBRegistered) 'Incomplete framework evidence accepted.'
    }
    Invoke-Case 'Native 3010 retains a pending restart even before QFE registration and expires on reboot' {
        $plan = Get-CriticalDotNetPlan (New-DeviceFixture)
        $assessment = [pscustomobject]@{ FixOnDisk = $false; ExactKBRegistered = $false; RebootPending = $false; Files = @() }
        $state = New-StateFixture -Restart $true -Code 3010
        Assert-True ((Get-CriticalDotNetDetection $plan $assessment $state) -eq 'StagedRestartRequiredUnverified') 'Deferred native stage lost.'
        $assessment.FixOnDisk = $true
        Assert-True ((Get-CriticalDotNetDetection $plan $assessment $state) -eq 'FixOnDiskRestartPending') 'Native required restart silently cleared without reboot.'
        $assessment.FixOnDisk = $false
        $plan.Device.LastBootUtc = $plan.Device.LastBootUtc.AddHours(2)
        Assert-True ((Get-CriticalDotNetDetection $plan $assessment $state) -eq 'NotDetected') 'Failed post-reboot verification reported as installed.'
    }
    Invoke-Case 'Already patched devices write app state without downloads or reinstalling patches' {
        function Initialize-CriticalDotNetLog { param($Component) }
        function Assert-CriticalDotNetElevation { }
        function Clear-CriticalDotNetDownloads { }
        function Get-CriticalDotNetDevice { New-DeviceFixture }
        function Get-CriticalDotNetAssessment {
            param($Plan)
            [pscustomobject]@{ FixOnDisk = $true; ExactKBRegistered = $false; RebootPending = $false; Files = @() }
        }
        function Get-CriticalDotNetState { $null }
        function Receive-CriticalDotNetPackage { throw 'Forbidden download on a patched fixture.' }
        Assert-True ((Invoke-CriticalDotNetInstall) -eq 0) 'Already patched fixture did not complete.'
        $state = Get-Content -LiteralPath (Join-Path $temporary 'state.json') -Raw | ConvertFrom-Json
        Assert-True ($state.AppVersion -eq $appVersion -and $state.Status -eq 'FixOnDisk' -and -not $state.RequiresRestart) 'Versioned state is incorrect.'
    }
    Invoke-Case '3010 before file and KB registration still persists explicit unverified staging' {
        function Initialize-CriticalDotNetLog { param($Component) }
        function Assert-CriticalDotNetElevation { }
        function Clear-CriticalDotNetDownloads { }
        function Get-CriticalDotNetDevice { New-DeviceFixture }
        function Get-CriticalDotNetAssessment {
            param($Plan)
            [pscustomobject]@{ FixOnDisk = $false; ExactKBRegistered = $false; RebootPending = $false; Files = @() }
        }
        function Get-CriticalDotNetState { $null }
        function Get-CimInstance { param($ClassName, $Filter) @() }
        function Receive-CriticalDotNetPackage { param($Package, $Path) }
        function Invoke-CriticalDotNetNativeInstall {
            param($Path, [ref]$NativeProcess)
            [pscustomobject]@{ Result = 'RestartRequired'; ExitCode = 3010; StillRunning = $false }
        }
        Assert-True ((Invoke-CriticalDotNetInstall) -eq 3010) 'Native restart code lost on deferred registration.'
        $state = Get-Content -LiteralPath (Join-Path $temporary 'state.json') -Raw | ConvertFrom-Json
        Assert-True ($state.Status -eq 'RestartRequiredUnverified' -and $state.RequiresRestart -and -not $state.FixOnDisk) 'Unverified stage shaped as protected success.'
    }
    Invoke-Case 'Native wait timeout is an explicit retry and never terminates servicing' {
        function Start-Process {
            param($FilePath, $ArgumentList, [switch]$PassThru)
            $process = [pscustomobject]@{ HasExited = $false }
            $process | Add-Member -MemberType ScriptMethod -Name WaitForExit -Value { param($Milliseconds) return $false }
            $process
        }
        $process = $null
        $result = Invoke-CriticalDotNetNativeInstall -Path (Join-Path $temporary 'synthetic.msu') -NativeProcess ([ref]$process)
        Assert-True ($result.Result -eq 'Retry' -and $result.ExitCode -eq 1618 -and $result.StillRunning -and
            $null -ne $process -and -not $process.HasExited) 'Timeout lost the running process or became successful.'
    }
    Invoke-Case 'A timed-out servicing payload is preserved and no success state is created' {
        function Initialize-CriticalDotNetLog { param($Component) }
        function Assert-CriticalDotNetElevation { }
        function Clear-CriticalDotNetDownloads { }
        function Get-CriticalDotNetDevice { New-DeviceFixture }
        function Get-CriticalDotNetAssessment {
            param($Plan)
            [pscustomobject]@{ FixOnDisk = $false; ExactKBRegistered = $false; RebootPending = $false; Files = @() }
        }
        function Get-CriticalDotNetState { $null }
        function Get-CimInstance { param($ClassName, $Filter) @() }
        function Receive-CriticalDotNetPackage {
            param($Package, $Path)
            $script:retainedFixture = $Path
            [IO.File]::WriteAllText($Path, 'synthetic servicing payload')
        }
        function Invoke-CriticalDotNetNativeInstall {
            param($Path, [ref]$NativeProcess)
            $NativeProcess.Value = [pscustomobject]@{ HasExited = $false }
            [pscustomobject]@{ Result = 'Retry'; ExitCode = 1618; StillRunning = $true }
        }
        function Save-CriticalDotNetState { throw 'Forbidden success-state write on timeout.' }
        Assert-True ((Invoke-CriticalDotNetInstall) -eq 1618) 'Timeout became app success.'
        Assert-True (Test-Path -LiteralPath $script:retainedFixture) 'Payload was deleted while servicing is running.'
    }
    Invoke-Case 'Logging errors stop install before downloads and uninstall never removes security patches' {
        function Initialize-CriticalDotNetLog { param($Component) throw 'Simulated log failure.' }
        function Receive-CriticalDotNetPackage { throw 'Forbidden native/download call.' }
        Assert-Throws { Invoke-CriticalDotNetInstall }
        function Initialize-CriticalDotNetLog { param($Component) }
        function Assert-CriticalDotNetElevation { }
        $Uninstall = $true
        Assert-Throws { Invoke-CriticalDotNetInstall }
        Assert-True (Test-Path -LiteralPath (Join-Path $temporary 'state.json')) 'Uninstall deleted installed state.'
    }
    Invoke-Case 'Logs are CMTrace UTC and bounded; installed-state corruption is explicit failure' {
        Write-CriticalDotNetLog -Message "Fixture`nmessage ]LOG]!>" -Severity 2
        $content = Get-Content -LiteralPath $script:CriticalLogPath -Raw
        Assert-True ($content -match 'time="[0-9:.]+\+000"' -and $content -match 'type="2"' -and $content -notmatch "Fixture`nmessage") 'Invalid UTC/sanitized CMTrace output.'
        [IO.File]::WriteAllText($script:CriticalLogPath, ('x' * 1048576))
        Write-CriticalDotNetLog 'After bounded rotation'
        Assert-True ((Get-Item -LiteralPath $script:CriticalLogPath).Length -lt 4096 -and
            (Get-Item -LiteralPath ([IO.Path]::ChangeExtension($script:CriticalLogPath, '.lo_'))).Length -eq 1048576) 'Log rotation is not bounded.'
        [IO.File]::WriteAllText((Join-Path $temporary 'state.json'), '{"SchemaVersion":999}')
        Assert-Throws { Get-CriticalDotNetState }
    }
    Invoke-Case 'Standalone scripts execute correct Intune output/exit contracts and honor the one-day restart configuration' {
        . (Join-Path $PSScriptRoot 'Build-CriticalDotNet.ps1')
        foreach ($entry in @('Install', 'Uninstall', 'Detect', 'Require')) {
            $bundled = New-CriticalDotNetBundledScript $entry
            Assert-True (-not $bundled.Contains(". (Join-Path `$PSScriptRoot 'Common.ps1')") -and
                -not $bundled.Contains("Join-Path `$PSScriptRoot 'app.json'")) 'Standalone script still requires package files.'
            Assert-True (([Text.Encoding]::UTF8.GetByteCount($bundled) + 3) -le 50000) 'Intune script exceeds 50 KB with BOM.'
        }
        foreach ($scenario in @('Install', 'Uninstall', 'Detected', 'NotDetected', 'Applicable', 'Unsupported')) {
            $entry = switch ($scenario) {
                { $_ -in @('Install', 'Uninstall') } { $_ }
                { $_ -in @('Detected', 'NotDetected') } { 'Detect' }
                default { 'Require' }
            }
            $folder = Join-Path $temporary $scenario
            $null = [IO.Directory]::CreateDirectory($folder)
            if ($scenario -in @('Detected', 'Uninstall')) {
                [IO.File]::WriteAllText((Join-Path $folder 'state.json'), ((New-StateFixture) | ConvertTo-Json))
            }
            $type = if ($scenario -eq 'Unsupported') { 3 } else { 1 }
            $fixture = @'
function Initialize-CriticalDotNetStorage { $script:CriticalRoot = '__ROOT__' }
function Assert-CriticalDotNetElevation { }
function Clear-CriticalDotNetDownloads { }
function Receive-CriticalDotNetPackage { throw 'Unexpected MSU download in synthetic test.' }
function Get-CriticalDotNetDevice {
    [pscustomobject]@{
        ProductType = __TYPE__; Build = 26200; Architecture = 'x64'
        FrameworkInstalled = $true; FrameworkRelease = 533320; Net35Installed = $false
        LastBootUtc = ([datetime]'2026-12-12T00:00:00Z').ToUniversalTime()
    }
}
function Get-CriticalDotNetFileEvidence {
    param($Plan)
    [pscustomobject]@{ Component = 'synthetic/System.Web.dll'; Version = '4.8.9366.0'; Minimum = '4.8.9366.0'; MeetsBaseline = $true }
}
function Get-HotFix { @() }
function Test-Path {
    param($LiteralPath, $PathType)
    if ($LiteralPath -like 'HKLM:*') { return $false }
    Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath
}
'@
            $fixture = $fixture.Replace('__ROOT__', $folder.Replace("'", "''")).Replace('__TYPE__', [string]$type)
            $bundled = New-CriticalDotNetBundledScript $entry
            $tokens = $null
            $errors = $null
            $ast = [Management.Automation.Language.Parser]::ParseInput($bundled, [ref]$tokens, [ref]$errors)
            $main = $ast.EndBlock.Statements[-1]
            $scriptPath = Join-Path $folder "$entry.ps1"
            [IO.File]::WriteAllText($scriptPath, $bundled.Insert($main.Extent.StartOffset, $fixture + [Environment]::NewLine),
                (New-Object Text.UTF8Encoding($true)))
            $stderr = Join-Path $folder 'stderr.txt'
            $start = New-Object Diagnostics.ProcessStartInfo
            $start.FileName = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
            $start.Arguments = '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}"' -f $scriptPath
            $start.UseShellExecute = $false
            $start.RedirectStandardOutput = $true
            $start.RedirectStandardError = $true
            $process = [Diagnostics.Process]::Start($start)
            try {
                $stdoutTask = $process.StandardOutput.ReadToEndAsync()
                $stderrTask = $process.StandardError.ReadToEndAsync()
                if (-not $process.WaitForExit(30000)) { throw 'Synthetic standalone test process exceeded 30 seconds.' }
                $stdout = $stdoutTask.GetAwaiter().GetResult()
                [IO.File]::WriteAllText($stderr, $stderrTask.GetAwaiter().GetResult())
                $code = $process.ExitCode
                $output = @()
                if ($stdout.Length -gt 0) { $output = @($stdout.TrimEnd("`r", "`n") -split '\r?\n') }
            } finally {
                if (-not $process.HasExited) { Stop-Process -Id $process.Id -ErrorAction Stop }
                $process.Dispose()
            }
            switch ($scenario) {
                Install {
                    $state = Get-Content -LiteralPath (Join-Path $folder 'state.json') -Raw | ConvertFrom-Json
                    Assert-True ($code -eq 0 -and $state.AppVersion -eq $appVersion -and $state.Status -eq 'FixOnDisk') 'Native PowerShell installer did not record the verified baseline.'
                }
                Uninstall {
                    Assert-True ($code -eq 1 -and (Get-Content -LiteralPath $stderr -Raw) -match 'UNINSTALL_UNSUPPORTED' -and
                        (Test-Path -LiteralPath (Join-Path $folder 'state.json'))) 'Native PowerShell uninstaller did not refuse patch removal.'
                }
                Detected { Assert-True ($code -eq 0 -and $output.Count -eq 1 -and $output[0] -eq "FixOnDisk; AppVersion=$appVersion; KB5137282") 'Detection output/exit is not the Intune contract.' }
                NotDetected { Assert-True ($code -eq 1 -and $output.Count -eq 0) 'Failed detection emitted success-shaped STDOUT.' }
                Applicable { Assert-True ($code -eq 0 -and $output.Count -eq 1 -and $output[0] -eq 'True') 'Requirement output is not a single Boolean True.' }
                Unsupported { Assert-True ($code -eq 1 -and $output.Count -eq 1 -and $output[0] -eq 'False' -and (Get-Item -LiteralPath $stderr).Length -gt 0) 'Unsupported requirement was not explicitly failed.' }
            }
        }
        $settings = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'intune-settings.json') -Raw | ConvertFrom-Json
        $restart = @($settings.returnCodes | Where-Object { $_.code -eq 3010 })
        Assert-True ($restart.Count -eq 1 -and $restart[0].type -eq 'Hard reboot' -and
            $settings.assignment.restartGracePeriodEnabled -and $settings.assignment.restartGracePeriodMinutes -eq 1440 -and
            $settings.appVersion -eq $script:CriticalManifest.appVersion) 'The one-day restart deadline or app-version contract is inconsistent.'
    }
    . (Join-Path $PSScriptRoot 'Build-CriticalDotNet.ps1')
    $manifest = $manifestJson | ConvertFrom-Json
    $dist = Join-Path $PSScriptRoot ('dist\' + $manifest.appVersion)
    if (Test-Path -LiteralPath $dist) {
        $expected = @{}
        foreach ($name in @('Install.ps1', 'Common.ps1', 'app.json')) {
            $expected[$name] = (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot ('src\' + $name)) -Algorithm SHA256).Hash.ToLowerInvariant()
        }
        $null = Test-CriticalDotNetPackage -Path (Join-Path $dist ("CriticalDotNet-{0}.intunewin" -f $manifest.appVersion)) -ExpectedHashes $expected
        $sums = @(Get-Content -LiteralPath (Join-Path $dist 'SHA256SUMS.txt'))
        $assets = @(Get-ChildItem -LiteralPath $dist -File | Where-Object { $_.Name -ne 'SHA256SUMS.txt' })
        Assert-True ($sums.Count -eq $assets.Count) 'Not every versioned asset has a checksum.'
        $seen = @{}
        foreach ($line in $sums) {
            if ($line -notmatch '^([a-f0-9]{64})  ([A-Za-z0-9.-]+)$') { throw 'Invalid checksum output shape.' }
            $name = $Matches[2]
            $digest = $Matches[1]
            Assert-True (-not $seen.ContainsKey($name)) 'Duplicate asset checksum.'
            $seen[$name] = $true
            Assert-True ((Get-FileHash -LiteralPath (Join-Path $dist $name) -Algorithm SHA256).Hash.ToLowerInvariant() -eq $digest) "Asset checksum differs: $name."
        }
        foreach ($entry in @('Install', 'Uninstall', 'Detect', 'Require')) {
            $expectedBytes = [Text.Encoding]::UTF8.GetPreamble() + [Text.Encoding]::UTF8.GetBytes((New-CriticalDotNetBundledScript $entry))
            $actualBytes = [IO.File]::ReadAllBytes((Join-Path $dist ("{0}-CriticalDotNet-{1}.ps1" -f $entry, $manifest.appVersion)))
            Assert-True ([Convert]::ToBase64String($expectedBytes) -ceq [Convert]::ToBase64String($actualBytes)) "Bundled $entry asset differs from current source."
        }
        Assert-True ((Get-FileHash -LiteralPath (Join-Path $dist 'intune-settings.json') -Algorithm SHA256).Hash -eq
            (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot 'intune-settings.json') -Algorithm SHA256).Hash) 'Published checklist differs from source.'
        Write-Output 'PASS: versioned asset SHA-256 values, decrypted source payload and standalone script bytes.'
    } else {
        Write-Output 'NOT_RUN: current-version dist artifacts do not yet exist; run the build before publication.'
    }
    Write-Output "PASS: $script:passed offline cases; no tenant contact, native installer, restart or scheduled-task registration."
} finally {
    if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Recurse -Force }
}
