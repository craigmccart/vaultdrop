
$ErrorActionPreference = 'Stop'
$repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$modulePath = Join-Path $repoRoot 'TestReceipt.psm1'
Import-Module -Name $modulePath -Force

$fixtureRoot = Join-Path ([System.IO.Path]::GetTempPath()) (
    'VaultDrop-receipt-self-test-' +
    (New-VaultDropRandomToken -Length 16))
$receiptPath = Join-Path $fixtureRoot 'receipt.json'

try {
    New-Item -ItemType Directory -Path (Join-Path $fixtureRoot 'src') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $fixtureRoot 'assets') -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $fixtureRoot 'global.json') -Value '{}' -Encoding utf8
    Set-Content -LiteralPath (Join-Path $fixtureRoot 'VaultDrop.sln') -Value 'fixture' -Encoding utf8
    Set-Content -LiteralPath (Join-Path $fixtureRoot 'Directory.Build.props') -Value '<Project />' -Encoding utf8
    Set-Content -LiteralPath (Join-Path $fixtureRoot 'run-tests.ps1') -Value 'fixture' -Encoding utf8
    Set-Content -LiteralPath (Join-Path $fixtureRoot 'build-release.ps1') -Value 'fixture' -Encoding utf8
    Set-Content -LiteralPath (Join-Path $fixtureRoot 'TestReceipt.psm1') -Value 'fixture' -Encoding utf8
    Set-Content -LiteralPath (Join-Path $fixtureRoot 'src\input.txt') -Value 'first' -Encoding utf8
    Set-Content -LiteralPath (Join-Path $fixtureRoot 'assets\app.ico') -Value 'first icon' -Encoding utf8

    $evidencePaths = [ordered]@{}
    foreach ($layer in @('Unit tests', 'UI cases', 'Visual render', 'BitLocker smoke')) {
        $path = Join-Path $fixtureRoot (($layer -replace ' ', '-').ToLowerInvariant() + '.log')
        Set-Content -LiteralPath $path -Value "$layer passed" -Encoding utf8
        $evidencePaths[$layer] = $path
    }

    $uiLog = $evidencePaths['UI cases']
    Set-Content -LiteralPath $uiLog -Value 'RESULT: ALL PASS (1 cases)' -Encoding utf8
    $uiCrash = Join-Path $fixtureRoot 'ui-crash.txt'
    if (-not (Test-VaultDropUiEvidence -ExitCode 0 -LogPath $uiLog -CrashPath $uiCrash)) {
        throw 'a clean UI process and ALL PASS log were rejected'
    }
    Set-Content -LiteralPath $uiCrash -Value 'boom' -Encoding utf8
    if (Test-VaultDropUiEvidence -ExitCode 0 -LogPath $uiLog -CrashPath $uiCrash) {
        throw 'fresh UI crash evidence was ignored'
    }
    Remove-Item -LiteralPath $uiCrash -Force
    if (Test-VaultDropUiEvidence -ExitCode 9 -LogPath $uiLog -CrashPath $uiCrash) {
        throw 'a non-zero UI process exit was accepted'
    }

    $summaryResults = [ordered]@{
        'Unit tests' = 'pass'
        'UI cases' = 'pass'
        'Visual render' = 'pass'
        'BitLocker smoke' = 'skipped'
    }
    $skippedOutcome = Get-VaultDropRunOutcome -Results $summaryResults
    if ($skippedOutcome.ExitCode -ne 0 -or
        $skippedOutcome.Message -match 'Everything passed' -or
        $skippedOutcome.Message -notmatch 'BitLocker smoke was skipped') {
        throw 'a successful unattended run must clearly report its skipped release smoke'
    }
    $summaryResults['BitLocker smoke'] = 'pass'
    $passedOutcome = Get-VaultDropRunOutcome -Results $summaryResults
    if ($passedOutcome.ExitCode -ne 0 -or $passedOutcome.Message -ne 'Everything passed.') {
        throw 'a complete four-layer pass did not retain the success summary'
    }

    $results = [ordered]@{
        'Unit tests' = 'pass'
        'UI cases' = 'pass'
        'Visual render' = 'pass'
        'BitLocker smoke' = 'pass'
    }
    $sourceAtStart = Get-VaultDropSourceFingerprint -RepositoryRoot $fixtureRoot
    $receipt = New-VaultDropTestReceipt -RepositoryRoot $fixtureRoot `
        -RunId '20260830-141500000-A1B2C3D4' -Results $results `
        -EvidencePaths $evidencePaths -SourceFingerprintAtStart $sourceAtStart
    $receipt | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $receiptPath -Encoding utf8

    Assert-VaultDropTestReceipt -RepositoryRoot $fixtureRoot -ReceiptPath $receiptPath | Out-Null

    Set-Content -LiteralPath (Join-Path $fixtureRoot 'src\input.txt') -Value 'changed' -Encoding utf8
    try {
        Assert-VaultDropTestReceipt -RepositoryRoot $fixtureRoot -ReceiptPath $receiptPath | Out-Null
        throw 'a receipt from different source bytes was accepted'
    }
    catch {
        if ($_.Exception.Message -notmatch 'source fingerprint') { throw }
    }

    Set-Content -LiteralPath (Join-Path $fixtureRoot 'src\input.txt') -Value 'first' -Encoding utf8
    Set-Content -LiteralPath (Join-Path $fixtureRoot 'assets\app.ico') -Value 'changed icon' -Encoding utf8
    try {
        Assert-VaultDropTestReceipt -RepositoryRoot $fixtureRoot -ReceiptPath $receiptPath | Out-Null
        throw 'a changed release asset was accepted'
    }
    catch {
        if ($_.Exception.Message -notmatch 'source fingerprint') { throw }
    }

    Set-Content -LiteralPath (Join-Path $fixtureRoot 'src\input.txt') -Value 'first' -Encoding utf8
    Set-Content -LiteralPath (Join-Path $fixtureRoot 'assets\app.ico') -Value 'first icon' -Encoding utf8
    $sourceAtStart = Get-VaultDropSourceFingerprint -RepositoryRoot $fixtureRoot
    Set-Content -LiteralPath (Join-Path $fixtureRoot 'src\input.txt') `
        -Value 'changed during the run' -Encoding utf8
    $changedDuringRunReceipt = New-VaultDropTestReceipt -RepositoryRoot $fixtureRoot `
        -RunId '20260830-141500001-A1B2C3D4' -Results $results `
        -EvidencePaths $evidencePaths -SourceFingerprintAtStart $sourceAtStart
    $changedDuringRunReceipt | ConvertTo-Json -Depth 8 |
        Set-Content -LiteralPath $receiptPath -Encoding utf8
    try {
        Assert-VaultDropTestReceipt -RepositoryRoot $fixtureRoot -ReceiptPath $receiptPath | Out-Null
        throw 'source changed during a test run but its receipt was accepted'
    }
    catch {
        if ($_.Exception.Message -notmatch 'changed during the test run') { throw }
    }

    Set-Content -LiteralPath (Join-Path $fixtureRoot 'src\input.txt') -Value 'first' -Encoding utf8
    $results['BitLocker smoke'] = 'skipped'
    $sourceAtStart = Get-VaultDropSourceFingerprint -RepositoryRoot $fixtureRoot
    $skippedReceipt = New-VaultDropTestReceipt -RepositoryRoot $fixtureRoot `
        -RunId '20260830-141500002-A1B2C3D4' -Results $results `
        -EvidencePaths $evidencePaths -SourceFingerprintAtStart $sourceAtStart
    $skippedReceipt | ConvertTo-Json -Depth 8 |
        Set-Content -LiteralPath $receiptPath -Encoding utf8
    try {
        Assert-VaultDropTestReceipt -RepositoryRoot $fixtureRoot -ReceiptPath $receiptPath | Out-Null
        throw 'a receipt with a skipped BitLocker smoke was accepted'
    }
    catch {
        if ($_.Exception.Message -notmatch 'BitLocker smoke') { throw }
    }

    Write-Host 'PASS: release receipts require four passing layers and exact source bytes'
}
finally {
    if (Test-Path -LiteralPath $fixtureRoot) {
        Remove-Item -LiteralPath $fixtureRoot -Recurse -Force
    }
}

# The child process failed on purpose above; report this script's own result.
exit 0
