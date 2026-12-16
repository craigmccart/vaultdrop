Set-StrictMode -Version Latest
$script:RequiredLayers = @(
    'Unit tests',
    'UI cases',
    'Visual render',
    'BitLocker smoke'
)

# --- Windows PowerShell 5.1 compatibility --------------------------------
# Windows ships 5.1 on .NET Framework, which lacks the .NET 5+ statics this
# module would otherwise reach for (Convert::ToHexString, SHA256::HashData,
# Path::GetRelativePath, Path::IsPathFullyQualified, RNG::GetHexString) and
# has no ConvertFrom-Json -AsHashtable. These wrappers behave the same on
# 5.1 and 7, so the release gate runs on a stock Windows box.

function Get-VaultDropHex {
    param([Parameter(Mandatory)] [byte[]]$Bytes)
    # Uppercase, matching Convert::ToHexString and Get-FileHash.
    return ([BitConverter]::ToString($Bytes) -replace '-', '').ToUpperInvariant()
}

function Get-VaultDropSha256Hex {
    param([Parameter(Mandatory)] [byte[]]$Bytes)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return Get-VaultDropHex -Bytes $sha.ComputeHash($Bytes) }
    finally { $sha.Dispose() }
}

function Get-VaultDropSha256HexOfStream {
    param([Parameter(Mandatory)] [System.IO.Stream]$Stream)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return Get-VaultDropHex -Bytes $sha.ComputeHash($Stream) }
    finally { $sha.Dispose() }
}

function Get-VaultDropPowerShellPath {
    # The self-tests re-invoke the release script. Use whichever host is
    # actually running, since pwsh is not present on a stock Windows box.
    $current = [System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    if ($current -and (Test-Path -LiteralPath $current -PathType Leaf)) { return $current }
    return (Get-Command powershell.exe).Source
}

function New-VaultDropRandomToken {
    # Uppercase like RandomNumberGenerator::GetHexString, which the receipt's
    # run-ID validator ([A-F0-9]) depends on.
    param([Parameter(Mandatory)] [ValidateRange(2, 128)] [int]$Length)
    $bytes = New-Object byte[] ([int][Math]::Ceiling($Length / 2))
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return (Get-VaultDropHex -Bytes $bytes).Substring(0, $Length)
}

function Get-VaultDropRelativePath {
    param(
        [Parameter(Mandatory)] [string]$Root,
        [Parameter(Mandatory)] [string]$Path
    )
    $rootFull = [System.IO.Path]::GetFullPath($Root).TrimEnd([char]'\', [char]'/')
    $pathFull = [System.IO.Path]::GetFullPath($Path)
    if (-not $pathFull.StartsWith($rootFull + [System.IO.Path]::DirectorySeparatorChar,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw "'$Path' is not beneath '$Root'."
    }
    return $pathFull.Substring($rootFull.Length).TrimStart([char]'\', [char]'/')
}

function Test-VaultDropFullyQualifiedPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    if ($Path.IndexOfAny([System.IO.Path]::GetInvalidPathChars()) -ge 0) { return $false }
    # Drive-absolute (C:\x), rejecting drive-relative (C:x); or a UNC path.
    if ($Path.Length -ge 3 -and $Path[1] -eq ':' -and
        ($Path[2] -eq '\' -or $Path[2] -eq '/')) { return $true }
    return ($Path.StartsWith('\\') -or $Path.StartsWith('//'))
}

function ConvertTo-VaultDropHashtable {
    param($InputObject)
    if ($null -eq $InputObject) { return $null }
    if ($InputObject -is [System.Collections.IDictionary]) {
        $result = @{}
        foreach ($key in @($InputObject.Keys)) {
            $result[[string]$key] = ConvertTo-VaultDropHashtable $InputObject[$key]
        }
        return $result
    }
    if ($InputObject -is [System.Management.Automation.PSCustomObject]) {
        $result = @{}
        foreach ($property in $InputObject.PSObject.Properties) {
            $result[$property.Name] = ConvertTo-VaultDropHashtable $property.Value
        }
        return $result
    }
    if ($InputObject -isnot [string] -and $InputObject -is [System.Collections.IEnumerable]) {
        return , @(foreach ($item in $InputObject) { ConvertTo-VaultDropHashtable $item })
    }
    return $InputObject
}

function Get-VaultDropSourceFingerprint {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string]$RepositoryRoot)

    $root = [System.IO.Path]::GetFullPath($RepositoryRoot)
    $inputs = @(
        'Directory.Build.props',
        'global.json',
        'VaultDrop.sln',
        'run-tests.ps1',
        'build-release.ps1',
        'TestReceipt.psm1',
        'LICENSE',
        'THIRD-PARTY-NOTICES.md',
        'docs/Release-notes.md',
        'NuGet.Config',
        'LICENSES',
        'assets',
        'scripts',
        'src',
        'tests',
        'tools'
    )

    $files = foreach ($input in $inputs) {
        $path = Join-Path $root $input
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            Get-Item -LiteralPath $path
            continue
        }
        if (Test-Path -LiteralPath $path -PathType Container) {
            Get-ChildItem -LiteralPath $path -Recurse -File | Where-Object {
                $_.FullName -notmatch '[\\/](bin|obj|TestResults)[\\/]'
            }
        }
    }

    $manifestLines = foreach ($file in @($files | Sort-Object FullName -Unique)) {
        $relativePath = (Get-VaultDropRelativePath -Root $root -Path $file.FullName).
            Replace([System.IO.Path]::DirectorySeparatorChar, '/')
        $fileHash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
        "$relativePath`0$fileHash`n"
    }
    if (@($manifestLines).Count -eq 0) {
        throw "No VaultDrop source inputs were found beneath $root."
    }

    $manifestBytes = [System.Text.Encoding]::UTF8.GetBytes($manifestLines -join '')
    return Get-VaultDropSha256Hex -Bytes $manifestBytes
}

function New-VaultDropTestReceipt {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string]$RepositoryRoot,
        [Parameter(Mandatory)] [string]$RunId,
        [Parameter(Mandatory)] [System.Collections.IDictionary]$Results,
        [Parameter(Mandatory)] [System.Collections.IDictionary]$EvidencePaths,
        [Parameter(Mandatory)] [string]$SourceFingerprintAtStart
    )

    if ($RunId -cnotmatch '^\d{8}-\d{9}-[A-F0-9]{8,64}$') {
        throw "Invalid VaultDrop test run ID '$RunId'."
    }
    if ($SourceFingerprintAtStart -cnotmatch '^[A-F0-9]{64}$') {
        throw 'The starting VaultDrop source fingerprint is invalid.'
    }

    $receiptResults = [ordered]@{}
    $receiptEvidence = [ordered]@{}
    foreach ($layer in $script:RequiredLayers) {
        if (-not $Results.Contains($layer)) {
            throw "Missing test result for '$layer'."
        }
        if (-not $EvidencePaths.Contains($layer)) {
            throw "Missing evidence path for '$layer'."
        }

        $evidencePath = [System.IO.Path]::GetFullPath([string]$EvidencePaths[$layer])
        if (-not (Test-Path -LiteralPath $evidencePath -PathType Leaf)) {
            throw "Missing evidence file for '$layer': $evidencePath"
        }

        $receiptResults[$layer] = [string]$Results[$layer]
        $receiptEvidence[$layer] = [ordered]@{
            path = $evidencePath
            sha256 = (Get-FileHash -LiteralPath $evidencePath -Algorithm SHA256).Hash
        }
    }

    $allPassed = @($script:RequiredLayers | Where-Object {
        [string]$receiptResults[$_] -cne 'pass'
    }).Count -eq 0
    $sourceFingerprint = Get-VaultDropSourceFingerprint -RepositoryRoot $RepositoryRoot
    $sourceStable = $sourceFingerprint -ceq $SourceFingerprintAtStart

    return [ordered]@{
        schemaVersion = 2
        runId = $RunId
        completedUtc = [DateTimeOffset]::UtcNow.ToString('O')
        overall = if ($allPassed -and $sourceStable) { 'pass' } else { 'FAIL' }
        sourceFingerprintAtStart = $SourceFingerprintAtStart
        sourceFingerprint = $sourceFingerprint
        sourceStable = $sourceStable
        results = $receiptResults
        evidence = $receiptEvidence
    }
}

function Test-VaultDropUiEvidence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [int]$ExitCode,
        [Parameter(Mandatory)] [string]$LogPath,
        [Parameter(Mandatory)] [string]$CrashPath
    )

    if ($ExitCode -ne 0 -or
        -not (Test-Path -LiteralPath $LogPath -PathType Leaf) -or
        (Test-Path -LiteralPath $CrashPath -PathType Leaf)) {
        return $false
    }
    return (Get-Content -LiteralPath $LogPath -Raw) -match 'RESULT: ALL PASS'
}

function Get-VaultDropRunOutcome {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [System.Collections.IDictionary]$Results)

    $failed = @($Results.Values | Where-Object { $_ -ceq 'FAIL' }).Count
    if ($failed -ne 0) {
        return [pscustomobject]@{
            ExitCode = 1
            Colour = 'Red'
            Message = "$failed layer(s) failed."
        }
    }

    $skipped = @($Results.Values | Where-Object { $_ -ceq 'skipped' }).Count
    if ($skipped -ne 0) {
        return [pscustomobject]@{
            ExitCode = 0
            Colour = 'Yellow'
            Message = 'Completed without failures. BitLocker smoke was skipped, so this run cannot authorise a release.'
        }
    }

    return [pscustomobject]@{
        ExitCode = 0
        Colour = 'Green'
        Message = 'Everything passed.'
    }
}

function Assert-VaultDropTestReceipt {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string]$RepositoryRoot,
        [Parameter(Mandatory)] [string]$ReceiptPath,
        [TimeSpan]$MaximumAge = [TimeSpan]::FromHours(24)
    )

    $resolvedReceipt = [System.IO.Path]::GetFullPath($ReceiptPath)
    if (-not (Test-Path -LiteralPath $resolvedReceipt -PathType Leaf)) {
        throw "Missing VaultDrop test receipt: $resolvedReceipt"
    }

    try {
        $receipt = ConvertTo-VaultDropHashtable (
            Get-Content -LiteralPath $resolvedReceipt -Raw | ConvertFrom-Json)
    }
    catch {
        throw "VaultDrop test receipt is not valid JSON: $($_.Exception.Message)"
    }
    if ($null -eq $receipt -or $receipt.schemaVersion -ne 2) {
        throw 'VaultDrop test receipt has an unsupported schema.'
    }
    $completed = [DateTimeOffset]::MinValue
    if (-not [DateTimeOffset]::TryParse(
            [string]$receipt.completedUtc,
            [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::RoundtripKind,
            [ref]$completed)) {
        throw 'VaultDrop test receipt has an invalid completion timestamp.'
    }
    $age = [DateTimeOffset]::UtcNow - $completed
    if ($age -lt [TimeSpan]::FromMinutes(-5) -or $age -gt $MaximumAge) {
        throw "VaultDrop test receipt is not fresh enough for release ($($completed.ToString('O')))."
    }
    if ([bool]$receipt.sourceStable -ne $true -or
        [string]$receipt.sourceFingerprintAtStart -cne [string]$receipt.sourceFingerprint) {
        throw 'VaultDrop source changed during the test run.'
    }

    foreach ($layer in $script:RequiredLayers) {
        if (-not $receipt.results.Contains($layer) -or
            [string]$receipt.results[$layer] -cne 'pass') {
            throw "VaultDrop test receipt layer '$layer' did not pass."
        }
        if (-not $receipt.evidence.Contains($layer)) {
            throw "VaultDrop test receipt has no evidence for '$layer'."
        }

        $entry = $receipt.evidence[$layer]
        $evidencePath = [string]$entry.path
        if (-not (Test-VaultDropFullyQualifiedPath -Path $evidencePath) -or
            -not (Test-Path -LiteralPath $evidencePath -PathType Leaf)) {
            throw "VaultDrop test evidence for '$layer' is missing: $evidencePath"
        }
        $actualEvidenceHash =
            (Get-FileHash -LiteralPath $evidencePath -Algorithm SHA256).Hash
        if ($actualEvidenceHash -cne [string]$entry.sha256) {
            throw "VaultDrop test evidence for '$layer' no longer matches its receipt."
        }
    }

    if ([string]$receipt.overall -cne 'pass') {
        throw 'VaultDrop test receipt does not record an overall pass.'
    }

    $actualFingerprint = Get-VaultDropSourceFingerprint -RepositoryRoot $RepositoryRoot
    if ($actualFingerprint -cne [string]$receipt.sourceFingerprint) {
        throw 'VaultDrop test receipt source fingerprint does not match the current tree.'
    }

    return $receipt
}

Export-ModuleMember -Function @(
    'Get-VaultDropHex',
    'Get-VaultDropSha256Hex',
    'Get-VaultDropSha256HexOfStream',
    'Get-VaultDropPowerShellPath',
    'New-VaultDropRandomToken',
    'Get-VaultDropRelativePath',
    'Test-VaultDropFullyQualifiedPath',
    'ConvertTo-VaultDropHashtable',
    'Get-VaultDropSourceFingerprint',
    'New-VaultDropTestReceipt',
    'Test-VaultDropUiEvidence',
    'Get-VaultDropRunOutcome',
    'Assert-VaultDropTestReceipt'
)
