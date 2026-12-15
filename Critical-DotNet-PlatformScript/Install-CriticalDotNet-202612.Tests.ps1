. (Join-Path $PSScriptRoot 'Install-CriticalDotNet-202612.ps1')

Describe 'Targeted critical .NET package selection' {
    It 'selects the same verified package for Windows 11 24H2 and 25H2' {
        (Get-CriticalDotNetPackage 26100 arm64 533320).KB | Should Be '5137282'
        (Get-CriticalDotNetPackage 26200 x64 533320).KB | Should Be '5137282'
    }
    It 'does not confuse 26H1 with 26H2' {
        (Get-CriticalDotNetPackage 28000 arm64 533510).KB | Should Be '5137297'
        (Get-CriticalDotNetPackage 26300 x64 533320).KB | Should Be '5137299'
    }
    It 'keeps the existing Windows 10 framework family' {
        (Get-CriticalDotNetPackage 19045 x64 528040).KB | Should Be '5137288'
        (Get-CriticalDotNetPackage 19045 x64 533325).KB | Should Be '5137285'
    }
    It 'rejects unknown builds, architectures and missing prerequisites' {
        { Get-CriticalDotNetPackage 22631 x64 533320 } | Should Throw
        { Get-CriticalDotNetPackage 28000 x86 533510 } | Should Throw
        { Get-CriticalDotNetPackage 19045 arm64 533325 } | Should Throw
        { Get-CriticalDotNetPackage 26100 x64 528040 } | Should Throw
    }
}

Describe 'Package integrity and native installer outcomes' {
    It 'blocks a tampered payload before installation' {
        $file = Join-Path $TestDrive 'package.msu'
        [IO.File]::WriteAllText($file, 'verified payload')
        $bytes = [IO.File]::ReadAllBytes($file)
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $digest = [Convert]::ToBase64String($sha.ComputeHash($bytes)) }
        finally { $sha.Dispose() }
        $package = @{ KB = 'test'; Algorithm = 'SHA256'; Digest = $digest }
        { Assert-CriticalDotNetHash $file $package } | Should Not Throw
        [IO.File]::WriteAllText($file, 'tampered payload')
        { Assert-CriticalDotNetHash $file $package } | Should Throw
    }
    It 'distinguishes restart-required from already installed' {
        (Get-CriticalDotNetInstallResult 3010) | Should Be 'InstalledRestartRequired'
        (Get-CriticalDotNetInstallResult 2359302) | Should Be 'AlreadyInstalled'
    }
    It 'never reports non-applicability, missing ESU or installer contention as success' {
        { Get-CriticalDotNetInstallResult 2149842967 } | Should Throw
        { Get-CriticalDotNetInstallResult -2145124329 } | Should Throw
        { Get-CriticalDotNetInstallResult 1618 } | Should Throw
    }
}

Describe 'One-day restart deadline' {
    BeforeEach { Mock Get-ScheduledTask { @() } }
    Mock Register-ScheduledTask {}

    It 'does not postpone an existing earlier deadline on retry' {
        Mock Get-ScheduledTask { [pscustomobject]@{ TaskName = 'Intune-CriticalDotNet-202612-Restart'; Triggers = @([pscustomobject]@{ StartBoundary = [datetime]::UtcNow.AddHours(1).ToString('o') }) } }
        Set-CriticalDotNetRestart ([datetime]::UtcNow) | Out-Null
        Assert-MockCalled Register-ScheduledTask -Times 0 -Exactly -Scope It
    }
    It 'warns ten minutes before the one-day deadline and skips a redundant restart' {
        $installed = [datetime]::UtcNow
        Set-CriticalDotNetRestart $installed | Out-Null
        Assert-MockCalled Register-ScheduledTask -Times 1 -Exactly -Scope It -ParameterFilter {
            $at = [datetime]$Trigger[0].StartBoundary
            $encoded = ($Action[0].Arguments -split '-EncodedCommand ')[1]
            $command = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($encoded))
            [Math]::Abs(($at.ToUniversalTime() - $installed.AddDays(1).AddMinutes(-10)).TotalSeconds) -lt 1 -and
                $command -match '/r /t 600' -and $command -match 'if \(\$boot -le \$installed\)'
        }
    }

}

Describe 'Staged update awaiting reboot verification' {
    Mock Get-CimInstance { [pscustomobject]@{ ProductType = 1 } }
    Mock Get-ItemPropertyValue {
        if ($Name -eq 'CurrentBuildNumber') { return '26200' }
        if ($Name -eq 'PROCESSOR_ARCHITECTURE') { return 'AMD64' }
        throw "Unexpected registry property $Name"
    }
    Mock Get-ItemProperty { [pscustomobject]@{ Install = 1; Release = 533320 } }
    Mock Test-Path { $false }
    Mock Get-HotFix { @() }
    Mock New-Item {}
    Mock Invoke-WebRequest {}
    Mock Assert-CriticalDotNetHash {}
    Mock Start-Process {
        $process = [pscustomobject]@{ ExitCode = 3010; HasExited = $true }
        $process | Add-Member -MemberType ScriptMethod -Name WaitForExit -Value { return $true }
        return $process
    }
    Mock Set-CriticalDotNetRestart {}

    It 'preserves the restart deadline even if KB registration is not yet visible' {
        { Invoke-CriticalDotNetUpdate } | Should Throw
        Assert-MockCalled Set-CriticalDotNetRestart -Times 1 -Exactly -Scope It
    }
}
