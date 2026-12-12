#Requires -Version 5.1
[CmdletBinding()]
param()

. (Join-Path $PSScriptRoot 'Common.ps1')
Initialize-CriticalDotNet -ManifestJson (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'app.json') -Raw)

try {
    Initialize-CriticalDotNetLog -Component Require
    $plan = Get-CriticalDotNetPlan (Get-CriticalDotNetDevice)
    Write-CriticalDotNetLog "APPLICABLE KB$($plan.Package.kb); NativeArchitecture=$($plan.Device.Architecture)."
    Write-Output 'True'
    exit 0
} catch {
    Write-CriticalDotNetFailure -Message $_.Exception.Message
    Write-Output 'False'
    exit 1
}
