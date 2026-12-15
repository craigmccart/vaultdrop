
$ErrorActionPreference = 'Stop'
$repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
Import-Module -Name (Join-Path $repoRoot 'TestReceipt.psm1') -Force
$missingReceipt = Join-Path $repoRoot 'TestResults\does-not-exist\receipt.json'
$unexpectedOutput = Join-Path ([System.IO.Path]::GetTempPath()) (
    'VaultDrop-release-gate-self-test-' +
    (New-VaultDropRandomToken -Length 16))

# Windows PowerShell 5.1 wraps a native command's stderr in ErrorRecords, which
# terminate under 'Stop' even when the exit code is what we are asserting on.
# This script's whole point is to observe a deliberate failure, so relax while
# the child runs and restore immediately after.
$previousPreference = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
try {
    $output = & (Get-VaultDropPowerShellPath) -NoProfile -File (Join-Path $repoRoot 'build-release.ps1') `
        -TestReceiptPath $missingReceipt -OutputDirectory $unexpectedOutput 2>&1
    $exitCode = $LASTEXITCODE
}
finally { $ErrorActionPreference = $previousPreference }
if ($exitCode -eq 0) { throw 'release build accepted a missing test receipt' }
if (($output -join "`n") -notmatch 'Missing VaultDrop test receipt') {
    throw "release build failed for the wrong reason: $($output -join ' | ')"
}
if (Test-Path -LiteralPath $unexpectedOutput) {
    throw 'release output was materialised before the test receipt gate passed'
}

Write-Host 'PASS: release materialisation is blocked before a test receipt is validated'

# The child process failed on purpose above; report this script's own result.
exit 0
