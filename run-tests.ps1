<#
.SYNOPSIS
  Runs every automated VaultDrop test layer and prints one summary.

.DESCRIPTION
  Four layers:
    1. Unit tests        - engine, scripts, config, copy/verify. No disks.
    2. UI cases          - the real windows, driven in-process. No admin.
    3. Visual render     - every window to PNG, asserts the embedded fonts.
    4. BitLocker smoke   - real encryption on a throwaway vault. Needs admin.

  Layer 4 self-elevates, so expect one UAC prompt unless you are already
  running elevated. Use -SkipSmoke to leave it out.

.EXAMPLE
  .\run-tests.ps1
  .\run-tests.ps1 -SkipSmoke
#>
[CmdletBinding()]
param(
    [switch]$SkipSmoke,
    [string]$WorkDir
)

$ErrorActionPreference = 'Stop'
# PowerShell's location and .NET's current directory are separate, so a
# relative -WorkDir would otherwise resolve against the process start
# directory rather than the caller's.
[Environment]::CurrentDirectory = (Get-Location).ProviderPath
$repo = $PSScriptRoot
if (!$WorkDir) { $WorkDir = Join-Path $repo 'TestResults\disposable' }
$WorkDir = [IO.Path]::GetFullPath($WorkDir)
$dotnet = (Get-Command dotnet.exe -CommandType Application | Select-Object -First 1).Source
if ((& $dotnet --version) -ne (Get-Content "$repo\global.json" -Raw | ConvertFrom-Json).sdk.version) {
    throw 'Install the SDK pinned in global.json and run from the repository root.'
}
$results = [ordered]@{}
$evidencePaths = [ordered]@{}
# Import before anything that calls into the module: the run ID needs it.
Import-Module (Join-Path $repo 'TestReceipt.psm1') -Force
$runId = (Get-Date -Format 'yyyyMMdd-HHmmssfff') + '-' +
    (New-VaultDropRandomToken -Length 8)
$evidenceDir = Join-Path $repo "TestResults\run-$runId"
$receiptPath = Join-Path $evidenceDir 'receipt.json'
New-Item -ItemType Directory -Path $evidenceDir -Force | Out-Null
$sourceFingerprintAtStart = Get-VaultDropSourceFingerprint -RepositoryRoot $repo

function Write-Head($text) {
    Write-Host ''
    Write-Host "== $text " -ForegroundColor Cyan -NoNewline
    Write-Host ('=' * [Math]::Max(0, 58 - $text.Length)) -ForegroundColor DarkGray
}

# ---- build once, so a compile error fails fast -------------------------

Write-Head 'Build'
& $dotnet build "$repo\VaultDrop.sln" --nologo -v minimal -p:RestoreLockedMode=true
if ($LASTEXITCODE -ne 0) { Write-Host 'Build failed.' -ForegroundColor Red; exit 1 }
Write-Host 'ok' -ForegroundColor Green

# ---- gate self-tests ----------------------------------------------------
# These prove the receipt and release gate still refuse bad input. If the
# gate itself is broken, every result below it is worthless, so abort early
# rather than issue a receipt nobody should trust.

Write-Head 'Gate self-tests'
& $dotnet "$repo\tests\VaultDrop.SmokeTest\bin\Debug\net10.0\VaultDrop.SmokeTest.dll" --self-test
if ($LASTEXITCODE -ne 0) { throw 'Smoke cleanup self-test failed.' }
foreach ($selfTest in @('TestReceipt.SelfTest.ps1', 'BuildReleaseGate.SelfTest.ps1', 'ReleaseNotices.SelfTest.ps1')) {
    $selfTestPath = Join-Path $repo "tests\$selfTest"
    & $selfTestPath
    if ($LASTEXITCODE -ne 0) {
        Write-Host "$selfTest failed; the release gate cannot be trusted." -ForegroundColor Red
        exit 1
    }
}

# ---- 1: unit tests ------------------------------------------------------

Write-Head 'Layer 1: unit tests'
$unit = & $dotnet test --solution "$repo\VaultDrop.sln" --no-build --no-restore 2>&1
$unitExitCode = $LASTEXITCODE
$unitLog = Join-Path $evidenceDir 'unit-tests.log'
$unit | Set-Content -LiteralPath $unitLog -Encoding utf8
$evidencePaths['Unit tests'] = $unitLog
$unitLine = $unit | Where-Object { $_ -match 'Passed!|Failed!' } | Select-Object -Last 1
Write-Host ($unitLine -join "`n")
$results['Unit tests'] = if ($unitExitCode -eq 0 -and $unitLine -match 'Test run summary: Passed!' -and
    ($unit -match '^\s*succeeded:\s+[1-9]\d*\s*$') -and ($unit -match '^\s*skipped:\s+0\s*$')) { 'pass' } else { 'FAIL' }

# ---- 2: UI cases --------------------------------------------------------

Write-Head 'Layer 2: UI cases against the real windows'
$uiDir = Join-Path $evidenceDir 'ui'
$uiExe = "$repo\tests\VaultDrop.UiTests\bin\Debug\net10.0-windows\VaultDrop.UiTests.exe"
$uiLog = Join-Path $uiDir 'ui-tests.log'
$uiCrash = Join-Path $uiDir 'crash.txt'
New-Item -ItemType Directory -Path $uiDir -Force | Out-Null
Remove-Item $uiLog, $uiCrash -Force -ErrorAction SilentlyContinue
# -PassThru + WaitForExit, never -Wait: Windows PowerShell 5.1's -Wait polls
# the descendant process tree and can wedge forever after everything has
# already exited, which it did in the field on this exact line.
$uiProcess = Start-Process $uiExe -ArgumentList ('"' + $uiDir + '"') -WindowStyle Hidden -PassThru
$uiProcess.WaitForExit()
if (Test-Path $uiLog) {
    $uiResult = (Get-Content $uiLog | Where-Object { $_ -match '^RESULT:' })
    Get-Content $uiLog | Where-Object { $_ -match '^(PASS|FAIL)' } | ForEach-Object {
        Write-Host $_ -ForegroundColor $(if ($_ -like 'PASS*') { 'Green' } else { 'Red' })
    }
    Write-Host $uiResult
} else {
    Write-Host 'No log produced.' -ForegroundColor Red
    Set-Content -LiteralPath $uiLog -Value 'No UI test log was produced.' -Encoding utf8
}
$uiOk = Test-VaultDropUiEvidence -ExitCode $uiProcess.ExitCode `
    -LogPath $uiLog -CrashPath $uiCrash
if (Test-Path -LiteralPath $uiCrash) {
    Write-Host 'The UI harness produced crash.txt.' -ForegroundColor Red
}
$results['UI cases'] = if ($uiOk) { 'pass' } else { 'FAIL' }
$evidencePaths['UI cases'] = $uiLog

# ---- 3: visual render ---------------------------------------------------

Write-Head 'Layer 3: visual render and font check'
$shotDir = Join-Path $evidenceDir 'visual'
$previewExe = "$repo\tests\VaultDrop.Preview\bin\Debug\net10.0-windows\VaultDrop.Preview.exe"
$previewLog = Join-Path $shotDir 'preview.log'
$previewError = Join-Path $shotDir 'preview-error.txt'
New-Item -ItemType Directory -Path $shotDir -Force | Out-Null
Remove-Item $previewLog, $previewError -Force -ErrorAction SilentlyContinue
Get-ChildItem $shotDir -Filter *.png -File -ErrorAction SilentlyContinue |
    Remove-Item -Force -ErrorAction SilentlyContinue
$previewProcess = Start-Process $previewExe -ArgumentList ('"' + $shotDir + '"') -WindowStyle Hidden -PassThru
$previewProcess.WaitForExit()
$rendered = @(Get-ChildItem $shotDir -Filter *.png -ErrorAction SilentlyContinue).Count
$fontLines = Get-Content $previewLog -ErrorAction SilentlyContinue | Where-Object { $_ -match '^RENDERED' }
$fontLines | ForEach-Object { Write-Host $_ }
Write-Host "$rendered windows rendered"
# A system font here means the brand did not ship, even though nothing crashed.
$fontsOk = ($fontLines.Count -eq 3) -and
    @($fontLines | Where-Object { $_ -notmatch 'embedded=True$' }).Count -eq 0 -and
    -not ($fontLines -match "Arial|Segoe|MS Shell")
$requiredShots = @(
    'main-locked.png', 'main-unlocked.png', 'main-unlocked-compact.png',
    'recovery-key.png', 'wizard-step1.png', 'wizard-hello.png',
    'wizard-add-this-pc.png', 'wizard-existing-recovery-proof.png', 'settings.png'
)
$shotsOk = @($requiredShots | Where-Object { -not (Test-Path (Join-Path $shotDir $_)) }).Count -eq 0
$previewOk = $previewProcess.ExitCode -eq 0 -and -not (Test-Path $previewError)
$results['Visual render'] = if ($previewOk -and $fontsOk -and $shotsOk -and $rendered -eq 9) { 'pass' } else { 'FAIL' }
if (-not (Test-Path -LiteralPath $previewLog -PathType Leaf)) {
    Set-Content -LiteralPath $previewLog -Value 'No visual preview log was produced.' -Encoding utf8
}
$evidencePaths['Visual render'] = $previewLog

# ---- 4: BitLocker smoke -------------------------------------------------

if ($SkipSmoke) {
    Write-Head 'Layer 4: BitLocker smoke (skipped)'
    $results['BitLocker smoke'] = 'skipped'
    $smokeEvidence = Join-Path $evidenceDir 'smoke-skipped.log'
    Set-Content -LiteralPath $smokeEvidence `
        -Value 'BitLocker smoke was explicitly skipped; this receipt cannot authorise a release.' `
        -Encoding utf8
    $evidencePaths['BitLocker smoke'] = $smokeEvidence
} else {
    Write-Head 'Layer 4: real BitLocker smoke test'
    Write-Host 'Approve the admin prompt when it appears.' -ForegroundColor Yellow
    $smokeDir = Join-Path $WorkDir "VaultDropTest-$runId"
    $smokeLog = Join-Path $smokeDir 'smoke.log'
    $smokeEvidenceDir = Join-Path $evidenceDir 'smoke'
    $smokeEvidence = Join-Path $smokeEvidenceDir 'smoke.log'
    New-Item -ItemType Directory -Path $smokeDir -Force | Out-Null
    New-Item -ItemType Directory -Path $smokeEvidenceDir -Force | Out-Null
    $smokeDll = "$repo\tests\VaultDrop.SmokeTest\bin\Debug\net10.0\VaultDrop.SmokeTest.dll"
    $started = Get-Date
    try {
        $smokeArguments = @(
            ('"' + $smokeDll + '"'),
            '--work-dir',
            ('"' + $smokeDir + '"')
        )
        $systemHost = Join-Path $env:ProgramFiles 'dotnet\dotnet.exe'
        $smokeHost = if (Test-Path $systemHost -PathType Leaf) { $systemHost } else { $dotnet }
        $smokeProcess = Start-Process $smokeHost -ArgumentList $smokeArguments `
            -WorkingDirectory $repo -Verb RunAs -WindowStyle Hidden -PassThru -ErrorAction Stop
        $smokeProcess.WaitForExit()
        if ((Test-Path $smokeLog) -and (Get-Item $smokeLog).LastWriteTime -gt $started) {
            Get-Content $smokeLog | Where-Object { $_ -match 'PASS|FAIL|RESULT' } | ForEach-Object {
                Write-Host $_ -ForegroundColor $(if ($_ -match 'FAIL') { 'Red' } else { 'Green' })
            }
            $results['BitLocker smoke'] =
                if ($smokeProcess.ExitCode -eq 0 -and
                    (Get-Content $smokeLog -Raw) -match 'RESULT: ALL PASS') { 'pass' } else { 'FAIL' }
        } else {
            Write-Host 'No fresh log; the run did not complete.' -ForegroundColor Red
            $results['BitLocker smoke'] = 'FAIL'
        }
    } catch {
        Write-Host "Could not start elevated: $($_.Exception.Message)" -ForegroundColor Red
        $results['BitLocker smoke'] = 'FAIL'
    }
    if (Test-Path -LiteralPath $smokeLog -PathType Leaf) {
        Copy-Item -LiteralPath $smokeLog -Destination $smokeEvidence
    } else {
        Set-Content -LiteralPath $smokeEvidence `
            -Value 'No fresh BitLocker smoke log was produced.' -Encoding utf8
    }
    $evidencePaths['BitLocker smoke'] = $smokeEvidence
}

# ---- summary ------------------------------------------------------------

Write-Head 'Summary'
foreach ($k in $results.Keys) {
    $v = $results[$k]
    $colour = switch ($v) { 'pass' { 'Green' } 'skipped' { 'DarkGray' } default { 'Red' } }
    Write-Host ("  {0,-18} {1}" -f $k, $v) -ForegroundColor $colour
}

$receipt = New-VaultDropTestReceipt -RepositoryRoot $repo -RunId $runId `
    -Results $results -EvidencePaths $evidencePaths `
    -SourceFingerprintAtStart $sourceFingerprintAtStart
$receipt | ConvertTo-Json -Depth 8 |
    Set-Content -LiteralPath $receiptPath -Encoding utf8
Write-Host "  receipt            $receiptPath" -ForegroundColor DarkGray
Write-Host ''
$outcome = Get-VaultDropRunOutcome -Results $results
Write-Host $outcome.Message -ForegroundColor $outcome.Colour
exit $outcome.ExitCode
