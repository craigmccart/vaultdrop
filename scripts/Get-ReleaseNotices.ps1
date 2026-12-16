[CmdletBinding()]
param([string]$RepositoryRoot = (Split-Path -Parent $PSScriptRoot))

$ErrorActionPreference = 'Stop'
$required = @(
    'LICENSE',
    'THIRD-PARTY-NOTICES.md',
    'src\VaultDrop\Fonts\OFL-ArchivoBlack.txt',
    'src\VaultDrop\Fonts\OFL-IBMPlex.txt',
    'LICENSES\DotNet-Library-License-10.0.16.txt',
    'LICENSES\DotNet-Runtime-10.0.16-LICENSE.txt',
    'LICENSES\DotNet-Runtime-10.0.16-THIRD-PARTY-NOTICES.txt',
    'LICENSES\WindowsDesktop-Runtime-10.0.16-LICENSE.txt',
    'LICENSES\CsWinRT-ff5227a4-LICENSE.txt',
    'LICENSES\Windows-SDK-10.0.26100.0-License.txt',
    'LICENSES\Windows-SDK-10.0.26100.0-Third-Party-Notices.txt'
)
$paths = @($required | ForEach-Object { Join-Path $RepositoryRoot $_ })
$sections = foreach ($path in $paths) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing release notice: $path" }
    $contents = [IO.File]::ReadAllText($path)
    if ([string]::IsNullOrWhiteSpace($contents)) { throw "Empty release notice: $path" }
    "===== $([IO.Path]::GetFileName($path)) =====`r`n`r`n$contents"
}
"VaultDrop licences and third-party notices`r`n`r`n" + ($sections -join "`r`n`r`n")
