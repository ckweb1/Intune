#Requires -Version 5.1
[CmdletBinding()]
param()

. (Join-Path $PSScriptRoot 'Common.ps1')
Initialize-CriticalDotNet -ManifestJson (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'app.json') -Raw)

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
