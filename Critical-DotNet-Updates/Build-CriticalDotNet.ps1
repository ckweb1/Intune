#Requires -Version 5.1
[CmdletBinding()]
param(
    [switch]$AcceptMicrosoftToolLicense,
    [ValidateNotNullOrEmpty()][string]$OutputRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:CriticalBuildRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $PSBoundParameters.ContainsKey('OutputRoot')) { $OutputRoot = Join-Path $script:CriticalBuildRoot 'dist' }
Add-Type -AssemblyName System.IO.Compression.FileSystem
Add-Type -AssemblyName System.IO.Compression

function New-CriticalDotNetBundledScript {
    param([ValidateSet('Install', 'Uninstall', 'Detect', 'Require')][string]$Entry)
    $source = Join-Path $script:CriticalBuildRoot 'src'
    $sourceEntry = if ($Entry -eq 'Uninstall') { 'Install' } else { $Entry }
    $body = Get-Content -LiteralPath (Join-Path $source "$sourceEntry.ps1") -Raw
    if ($Entry -eq 'Uninstall') {
        $parameter = 'param([switch]$Uninstall)'
        if (-not $body.Contains($parameter)) { throw 'Unknown uninstall bootstrap.' }
        $body = $body.Replace($parameter, '$Uninstall = $true')
    }
    $common = Get-Content -LiteralPath (Join-Path $source 'Common.ps1') -Raw
    $manifest = Get-Content -LiteralPath (Join-Path $source 'app.json') -Raw
    $loader = ". (Join-Path `$PSScriptRoot 'Common.ps1')"
    $initialize = "Initialize-CriticalDotNet -ManifestJson (Get-Content -LiteralPath (Join-Path `$PSScriptRoot 'app.json') -Raw)"
    if (-not $body.Contains($loader) -or -not $body.Contains($initialize)) { throw "Unknown $Entry bootstrap; refusing an incomplete standalone script." }
    $embedded = "Initialize-CriticalDotNet -ManifestJson @'`r`n" + $manifest.TrimEnd() + "`r`n'@"
    $bundled = $body.Replace($loader, $common).Replace($initialize, $embedded)
    if (([Text.Encoding]::UTF8.GetByteCount($bundled) + 3) -gt 50000) { throw "$Entry standalone script exceeds 50 KB with UTF-8 BOM." }
    $tokens = $null
    $errors = $null
    $null = [Management.Automation.Language.Parser]::ParseInput($bundled, [ref]$tokens, [ref]$errors)
    if ($errors.Count -gt 0) { throw ($errors | Out-String) }
    $bundled
}

function Get-CriticalDotNetZipBytes {
    param([Parameter(Mandatory = $true)]$Entry)
    if ($Entry.Length -gt 8388608) { throw 'Unexpectedly large archive entry.' }
    $stream = $Entry.Open()
    $memory = New-Object IO.MemoryStream
    try { $stream.CopyTo($memory); return ,$memory.ToArray() }
    finally { $stream.Dispose(); $memory.Dispose() }
}

function Test-CriticalDotNetPackage {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)]$ExpectedHashes)
    $archive = [IO.Compression.ZipFile]::OpenRead($Path)
    try {
        $metadata = $archive.GetEntry('IntuneWinPackage/Metadata/Detection.xml')
        if ($null -eq $metadata) { throw 'Missing Intune Detection.xml.' }
        $xmlBytes = Get-CriticalDotNetZipBytes $metadata
        $xml = New-Object Xml.XmlDocument
        $xml.XmlResolver = $null
        $xml.LoadXml([Text.Encoding]::UTF8.GetString($xmlBytes))
        $info = $xml.ApplicationInfo
        if ($info.SetupFile -ne 'Install.ps1' -or $info.ToolVersion -notmatch '^1\.8\.7(\.0)?$') {
            throw 'Unexpected Intune setup file or tool version.'
        }
        $payload = $archive.GetEntry("IntuneWinPackage/Contents/$($info.FileName)")
        if ($null -eq $payload) { throw 'Missing encrypted Intune payload.' }
        $encrypted = Get-CriticalDotNetZipBytes $payload
        $encryption = $info.EncryptionInfo
        if ($encryption.FileDigestAlgorithm -ne 'SHA256' -or $encrypted.Length -lt 64) { throw 'Unsupported encrypted payload format.' }
        $key = [Convert]::FromBase64String($encryption.EncryptionKey)
        $macKey = [Convert]::FromBase64String($encryption.MacKey)
        $iv = [Convert]::FromBase64String($encryption.InitializationVector)
        if ($key.Length -ne 32 -or $macKey.Length -ne 32 -or $iv.Length -ne 16) { throw 'Invalid Intune encryption metadata.' }
        $hmac = New-Object Security.Cryptography.HMACSHA256(,$macKey)
        try { $mac = $hmac.ComputeHash($encrypted, 32, $encrypted.Length - 32) }
        finally { $hmac.Dispose() }
        if ([Convert]::ToBase64String($mac) -ne $encryption.Mac -or
            [Convert]::ToBase64String($encrypted[0..31]) -ne $encryption.Mac -or
            [Convert]::ToBase64String($encrypted[32..47]) -ne $encryption.InitializationVector) {
            throw 'Intune payload MAC or IV validation failed.'
        }
        # Microsoft profile 1 stores MAC (32 bytes), IV (16 bytes), then AES-CBC ciphertext.
        $aes = [Security.Cryptography.Aes]::Create()
        try {
            $aes.Key = $key
            $aes.IV = $iv
            $aes.Mode = 'CBC'
            $aes.Padding = 'PKCS7'
            $decryptor = $aes.CreateDecryptor()
            try { $plaintext = $decryptor.TransformFinalBlock($encrypted, 48, $encrypted.Length - 48) }
            finally { $decryptor.Dispose() }
        } finally { $aes.Dispose() }
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $digest = [Convert]::ToBase64String($sha.ComputeHash($plaintext)) }
        finally { $sha.Dispose() }
        if ($digest -ne $encryption.FileDigest -or $plaintext.Length -ne [long]$info.UnencryptedContentSize) {
            throw 'Decrypted Intune content digest or size does not match metadata.'
        }
        $memory = New-Object IO.MemoryStream(,$plaintext)
        $inner = New-Object IO.Compression.ZipArchive($memory, [IO.Compression.ZipArchiveMode]::Read, $false)
        try {
            $files = @($inner.Entries | Where-Object { $_.Name })
            if ($files.Count -ne $ExpectedHashes.Count) { throw 'Unexpected file count in the decrypted payload.' }
            foreach ($file in $files) {
                if (-not $ExpectedHashes.ContainsKey($file.FullName)) { throw "Unapproved payload file: $($file.FullName)." }
                $bytes = Get-CriticalDotNetZipBytes $file
                $sha = [Security.Cryptography.SHA256]::Create()
                try { $hash = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant() }
                finally { $sha.Dispose() }
                if ($hash -ne $ExpectedHashes[$file.FullName]) { throw "Packaged source differs: $($file.FullName)." }
            }
        } finally { $inner.Dispose(); $memory.Dispose() }
        [pscustomobject]@{ Status = 'PASS'; SetupFile = $info.SetupFile; ToolVersion = $info.ToolVersion; SourceFiles = @($ExpectedHashes.Keys | Sort-Object) }
    } finally { $archive.Dispose() }
}

function Invoke-CriticalDotNetBuild {
    if (-not $AcceptMicrosoftToolLicense) { throw 'Review the Microsoft license in toolchain.json, then pass -AcceptMicrosoftToolLicense to download/use its tool.' }
    $toolchain = Get-Content -LiteralPath (Join-Path $script:CriticalBuildRoot 'toolchain.json') -Raw | ConvertFrom-Json
    . (Join-Path $script:CriticalBuildRoot 'src\Common.ps1')
    Initialize-CriticalDotNet -ManifestJson (Get-Content -LiteralPath (Join-Path $script:CriticalBuildRoot 'src\app.json') -Raw)
    $version = $script:CriticalManifest.appVersion
    $output = [IO.Path]::GetFullPath((Join-Path $OutputRoot $version))
    if (Test-Path -LiteralPath $output) { throw "Versioned output already exists; refusing to overwrite $version. Use a fresh OutputRoot for a rebuild." }
    $toolDirectory = Join-Path $script:CriticalBuildRoot ('.tools\' + $toolchain.version)
    $null = [IO.Directory]::CreateDirectory($toolDirectory)
    $tool = Join-Path $toolDirectory 'IntuneWinAppUtil.exe'
    if (-not (Test-Path -LiteralPath $tool)) {
        Invoke-WebRequest -UseBasicParsing -Uri $toolchain.url -OutFile $tool -TimeoutSec 120
    }
    if ((Get-FileHash -LiteralPath $tool -Algorithm SHA256).Hash -ne $toolchain.sha256) { throw 'Official preparation-tool SHA-256 mismatch; execution blocked.' }
    $reportedVersion = & $tool -v 2>&1
    if ($LASTEXITCODE -ne 0 -or ($reportedVersion -join ' ') -notmatch ([regex]::Escape($toolchain.version))) { throw 'Preparation-tool version check failed.' }
    $work = [IO.Path]::GetFullPath((Join-Path $script:CriticalBuildRoot ('.work\' + [guid]::NewGuid())))
    $null = [IO.Directory]::CreateDirectory($work)
    try {
        $source = Join-Path $work 'source'
        $packages = Join-Path $work 'package'
        $ready = Join-Path $work 'ready'
        foreach ($directory in @($source, $packages, $ready)) { $null = [IO.Directory]::CreateDirectory($directory) }
        $expected = @{}
        foreach ($name in @('Install.ps1', 'Common.ps1', 'app.json')) {
            $original = Join-Path $script:CriticalBuildRoot ('src\' + $name)
            Copy-Item -LiteralPath $original -Destination (Join-Path $source $name)
            $expected[$name] = (Get-FileHash -LiteralPath $original -Algorithm SHA256).Hash.ToLowerInvariant()
        }
        foreach ($entry in @('Install', 'Uninstall', 'Detect', 'Require')) {
            $path = Join-Path $ready ("{0}-CriticalDotNet-{1}.ps1" -f $entry, $version)
            [IO.File]::WriteAllText($path, (New-CriticalDotNetBundledScript $entry), (New-Object Text.UTF8Encoding($true)))
        }
        $toolOutput = & $tool -c $source -s 'Install.ps1' -o $packages -q 2>&1
        if ($LASTEXITCODE -ne 0) { throw ("Preparation tool failed: " + ($toolOutput -join [Environment]::NewLine)) }
        $generated = Join-Path $packages 'Install.intunewin'
        if (-not (Test-Path -LiteralPath $generated) -or (Get-Item -LiteralPath $generated).Length -le 0) { throw 'No valid-size intunewin was generated.' }
        $verification = Test-CriticalDotNetPackage -Path $generated -ExpectedHashes $expected
        $packageName = "CriticalDotNet-$version.intunewin"
        Move-Item -LiteralPath $generated -Destination (Join-Path $ready $packageName)
        Copy-Item -LiteralPath (Join-Path $script:CriticalBuildRoot 'intune-settings.json') -Destination (Join-Path $ready 'intune-settings.json')
        $report = [ordered]@{
            AppVersion = $version; PatchRelease = $script:CriticalManifest.patchRelease
            BuildUtc = [datetime]::UtcNow.ToString('o'); ToolVersion = $toolchain.version
            ToolCommit = $toolchain.commit; ToolSHA256 = $toolchain.sha256
            PackageValidation = $verification; SourceSHA256 = $expected
            NativeUpdateInstall = 'NOT_RUN'; NativeRestartVerification = 'NOT_RUN'; TenantDeployment = 'NOT_RUN'
            Notice = 'Preparation uses random encryption; source contents are reproducible, encrypted package bytes are not.'
        }
        [IO.File]::WriteAllText((Join-Path $ready 'build-report.json'), ($report | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding($false)))
        $sums = @(Get-ChildItem -LiteralPath $ready -File | Sort-Object Name | ForEach-Object {
            "{0}  {1}" -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant(), $_.Name
        })
        [IO.File]::WriteAllLines((Join-Path $ready 'SHA256SUMS.txt'), $sums, (New-Object Text.UTF8Encoding($false)))
        $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($output))
        Move-Item -LiteralPath $ready -Destination $output
        Write-Output "PASS: verified source payload, native Intune package, standalone scripts and SHA256SUMS; version $version."
        Write-Output "Output: $output"
    } finally {
        if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-CriticalDotNetBuild
}
