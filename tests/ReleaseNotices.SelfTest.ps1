$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$generator = Join-Path $repoRoot 'scripts\Get-ReleaseNotices.ps1'
$notices = & $generator -RepositoryRoot $repoRoot
$sourceFiles = @(
    (Join-Path $repoRoot 'LICENSE'),
    (Join-Path $repoRoot 'THIRD-PARTY-NOTICES.md'),
    (Join-Path $repoRoot 'src\VaultDrop\Fonts\OFL-ArchivoBlack.txt'),
    (Join-Path $repoRoot 'src\VaultDrop\Fonts\OFL-IBMPlex.txt')
) + @(Get-ChildItem -LiteralPath (Join-Path $repoRoot 'LICENSES') -File -Filter '*.txt' |
    ForEach-Object FullName)
foreach ($sourceFile in $sourceFiles) {
    if (-not $notices.Contains([IO.File]::ReadAllText($sourceFile))) {
        throw "Release notices omit or change the text of $sourceFile"
    }
}
if ($notices.Contains($repoRoot)) { throw 'Release notices contain the local checkout path.' }
if ($notices -cne (& $generator -RepositoryRoot $repoRoot)) {
    throw 'Release notice generation is not deterministic.'
}
$fixture = Join-Path ([IO.Path]::GetTempPath()) ('VaultDrop-notices-' + [Guid]::NewGuid().ToString('N'))
try {
    foreach ($sourceFile in $sourceFiles) {
        $relative = $sourceFile.Substring($repoRoot.Length).TrimStart('\', '/')
        $destination = Join-Path $fixture $relative
        New-Item -ItemType Directory -Path (Split-Path -Parent $destination) -Force | Out-Null
        Copy-Item -LiteralPath $sourceFile -Destination $destination
    }
    $missingNotice = Join-Path $fixture 'LICENSES\CsWinRT-8649ee3e-LICENSE.txt'
    Remove-Item -LiteralPath $missingNotice
    $rejected = $false
    try { & $generator -RepositoryRoot $fixture | Out-Null }
    catch {
        if ($_.Exception.Message -notlike '*Missing release notice:*CsWinRT*') { throw }
        $rejected = $true
    }
    if (-not $rejected) { throw 'Release notice generation accepted a missing dependency licence.' }
}
finally {
    $resolvedFixture = [IO.Path]::GetFullPath($fixture)
    $tempPrefix = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\'
    if (-not $resolvedFixture.StartsWith($tempPrefix, [StringComparison]::OrdinalIgnoreCase) -or
        (Split-Path -Leaf $resolvedFixture) -notmatch '^VaultDrop-notices-[a-f0-9]{32}$') {
        throw 'Refusing to remove an unexpected notice-test fixture path.'
    }
    if (Test-Path -LiteralPath $resolvedFixture) { Remove-Item -LiteralPath $resolvedFixture -Recurse -Force }
}
Write-Host 'PASS: release notices retain every bundled licence and are deterministic'
exit 0
