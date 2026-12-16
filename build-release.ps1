
[CmdletBinding()]
param(
    [string]$OutputDirectory,
    [Parameter(Mandatory)] [string]$TestReceiptPath
)

$ErrorActionPreference = 'Stop'
# PowerShell's location and .NET's current directory are separate. Without
# this, [IO.Path]::GetFullPath resolves a relative -TestReceiptPath against
# wherever the process started, not where the caller actually is, which is
# exactly how the documented command line is used.
[Environment]::CurrentDirectory = (Get-Location).ProviderPath
$repoRoot = $PSScriptRoot
$receiptModule = Join-Path $repoRoot 'TestReceipt.psm1'
Import-Module $receiptModule -Force
$TestReceiptPath = [System.IO.Path]::GetFullPath($TestReceiptPath)
$validatedReceipt = Assert-VaultDropTestReceipt -RepositoryRoot $repoRoot `
    -ReceiptPath $TestReceiptPath
Write-Host "Test receipt verified: $TestReceiptPath"
Write-Host "Test run: $($validatedReceipt.runId)"

# The brand icon must be multi-resolution: a single 256px frame renders muddy
# at taskbar sizes, which is exactly how the icon once looked generic. Verify
# only — regenerating here would change fingerprinted bytes and void the
# receipt; scripts\build-brand-assets.ps1 is a dev-time step before the gate.
$icoBytes = [System.IO.File]::ReadAllBytes((Join-Path $repoRoot 'assets\vaultdrop.ico'))
if ($icoBytes.Length -lt 6 -or [BitConverter]::ToUInt16($icoBytes, 4) -lt 7) {
    throw ("assets\vaultdrop.ico is missing its small icon frames. " +
        "Run scripts\build-brand-assets.ps1, then re-run the full test gate.")
}
$expectedSdk = (Get-Content -LiteralPath (Join-Path $repoRoot 'global.json') -Raw |
    ConvertFrom-Json).sdk.version
$actualSdk = (& dotnet --version).Trim()
if ($LASTEXITCODE -ne 0 -or $actualSdk -ne $expectedSdk) {
    throw "VaultDrop requires .NET SDK $expectedSdk; found '$actualSdk'."
}

if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $OutputDirectory = Join-Path $repoRoot "artifacts\release-$stamp"
}

$releaseOut = [System.IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $releaseOut) {
    throw "Release output already exists: $releaseOut"
}

function Assert-ExactDirectoryEntries {
    param(
        [Parameter(Mandatory)] [string]$Directory,
        [Parameter(Mandatory)] [string[]]$ExpectedNames,
        [Parameter(Mandatory)] [string]$Label
    )

    if (-not (Test-Path -LiteralPath $Directory -PathType Container)) {
        throw "Missing $Label directory: $Directory"
    }
    $entries = @(Get-ChildItem -LiteralPath $Directory -Force)
    $actualNames = @($entries | ForEach-Object Name)
    $unexpected = @($entries | Where-Object {
        $_.PSIsContainer -or $_.Name -cnotin $ExpectedNames
    })
    $missing = @($ExpectedNames | Where-Object { $_ -cnotin $actualNames })
    if ($entries.Count -ne $ExpectedNames.Count -or $unexpected.Count -ne 0 -or $missing.Count -ne 0) {
        $display = if ($actualNames.Count -eq 0) { '<empty>' } else { $actualNames -join ', ' }
        throw "Unexpected $Label entries: $display"
    }
}

function Assert-EmbeddedPayload {
    param(
        [Parameter(Mandatory)] [string]$AssemblyPath,
        [Parameter(Mandatory)] [string]$ResourceName,
        [Parameter(Mandatory)] [string]$MetadataKey,
        [Parameter(Mandatory)] [string]$PayloadPath
    )

    # Delegated to a .NET 10 tool: Windows PowerShell 5.1 runs on .NET
    # Framework and cannot load a .NET 10 assembly to read its metadata.
    if (-not $script:ReleaseCheckExe) {
        throw 'The release payload verifier was not published before use.'
    }

    $resolvedAssembly = (Resolve-Path -LiteralPath $AssemblyPath).Path
    $resolvedPayload = (Resolve-Path -LiteralPath $PayloadPath).Path
    & $script:ReleaseCheckExe $resolvedAssembly $ResourceName $MetadataKey $resolvedPayload
    if ($LASTEXITCODE -ne 0) {
        throw "Embedded payload verification failed for $ResourceName."
    }
}

$tempRoot = [System.IO.Path]::GetFullPath([System.IO.Path]::GetTempPath())
$buildRoot = [System.IO.Path]::GetFullPath((Join-Path $tempRoot (
    'VaultDrop-release-build-' +
    (New-VaultDropRandomToken -Length 24))))
$trimChars = [char[]]@(
    [System.IO.Path]::DirectorySeparatorChar,
    [System.IO.Path]::AltDirectorySeparatorChar)
$tempPrefix = $tempRoot.TrimEnd($trimChars) + [System.IO.Path]::DirectorySeparatorChar
if (-not $buildRoot.StartsWith($tempPrefix, [System.StringComparison]::OrdinalIgnoreCase) -or
    (Split-Path -Leaf $buildRoot) -notlike 'VaultDrop-release-build-*' -or
    (Test-Path -LiteralPath $buildRoot)) {
    throw "Refusing unsafe or reused release staging path: $buildRoot"
}
[System.IO.Directory]::CreateDirectory($buildRoot) | Out-Null

$stagedReleaseOut = Join-Path $buildRoot 'public'
$embeddedSetupDirectory = Join-Path $buildRoot 'payloads\setup'
$embeddedBrokerDirectory = Join-Path $buildRoot 'payloads\broker'
$pathSeparator = [System.IO.Path]::DirectorySeparatorChar
$releaseProperties = @(
    "-p:VaultDropReleaseBuildRoot=$buildRoot"
    "-p:EmbeddedSetupPublishDir=$embeddedSetupDirectory$pathSeparator"
    "-p:EmbeddedBrokerPublishDir=$embeddedBrokerDirectory$pathSeparator"
    "-p:PathMap=$repoRoot=/_/%2C$buildRoot=/_build/"
)

$hash = $null
$materializeRoot = $null
try {
    & dotnet restore (Join-Path $repoRoot 'VaultDrop.sln') --locked-mode --force `
        -p:Configuration=Release @releaseProperties
    if ($LASTEXITCODE -ne 0) { throw 'Locked and audited solution restore failed.' }

    & dotnet publish (Join-Path $repoRoot 'src\VaultDrop\VaultDrop.csproj') `
        -c Release -r win-x64 --self-contained true --no-restore `
        -p:PublishSingleFile=true -p:DebugSymbols=false -p:DebugType=None `
        -p:CopyOutputSymbolsToPublishDirectory=false @releaseProperties -o $stagedReleaseOut
    if ($LASTEXITCODE -ne 0) { throw 'VaultDrop publish failed.' }

    $releaseCheckDir = Join-Path (Join-Path $buildRoot 'tools') 'release-check'
    & dotnet publish (Join-Path $repoRoot 'tools\VaultDrop.ReleaseCheck\VaultDrop.ReleaseCheck.csproj') `
        -c Release --no-restore @releaseProperties -o $releaseCheckDir
    if ($LASTEXITCODE -ne 0) { throw 'Release payload verifier publish failed.' }
    $script:ReleaseCheckExe = Join-Path $releaseCheckDir 'VaultDrop.ReleaseCheck.exe'
    if (-not (Test-Path -LiteralPath $script:ReleaseCheckExe -PathType Leaf)) {
        throw 'Release payload verifier was not produced.'
    }

    Assert-ExactDirectoryEntries $stagedReleaseOut @('VaultDrop.exe') 'public release'
    Assert-ExactDirectoryEntries $embeddedSetupDirectory @('VaultDrop.Setup.exe') 'embedded Setup publish'
    Assert-ExactDirectoryEntries $embeddedBrokerDirectory @('VaultDrop.Broker.exe') 'embedded Broker publish'

    $setupPayloadPath = Join-Path $embeddedSetupDirectory 'VaultDrop.Setup.exe'
    $brokerPayloadPath = Join-Path $embeddedBrokerDirectory 'VaultDrop.Broker.exe'
    Assert-EmbeddedPayload `
        (Join-Path $buildRoot 'obj\VaultDrop\Release\net10.0-windows\win-x64\VaultDrop.dll') `
        'VaultDrop.Payload.VaultDrop.Setup.exe' `
        'VaultDrop.EmbeddedSetup.SHA256' `
        $setupPayloadPath

    Assert-EmbeddedPayload `
        (Join-Path $buildRoot 'obj\VaultDrop.Setup\Release\net10.0-windows\win-x64\VaultDrop.Setup.dll') `
        'VaultDrop.Setup.Payload.VaultDrop.Broker.exe' `
        'VaultDrop.EmbeddedBroker.SHA256' `
        $brokerPayloadPath

    $desktopPath = Join-Path $stagedReleaseOut 'VaultDrop.exe'
    $noticesPath = Join-Path $stagedReleaseOut 'ThirdPartyNotices.txt'
    $notices = & (Join-Path $repoRoot 'scripts\Get-ReleaseNotices.ps1') -RepositoryRoot $repoRoot
    [IO.File]::WriteAllText($noticesPath, $notices, (New-Object Text.UTF8Encoding($false)))
    Assert-ExactDirectoryEntries $stagedReleaseOut @('VaultDrop.exe', 'ThirdPartyNotices.txt') 'desktop staging'
    Copy-Item -LiteralPath $setupPayloadPath -Destination $stagedReleaseOut
    # Compile a separate outer installer with no sidecar inputs at install time.
    # Its intermediate directory must never contaminate the embedded helper.
    $outer = Join-Path $buildRoot 'installer'
    $outerOut = Join-Path $outer 'publish'
    $outerProperties = @(
        "-p:VaultDropReleaseBuildRoot=$outer"
        "-p:EmbeddedBrokerPublishDir=$embeddedBrokerDirectory$pathSeparator"
        "-p:InstallerPayloadRoot=$stagedReleaseOut"
        "-p:PathMap=$repoRoot=/_/%2C$buildRoot=/_build/"
    )
    $setupProject = Join-Path $repoRoot 'src\VaultDrop.Setup\VaultDrop.Setup.csproj'
    & dotnet restore $setupProject --locked-mode --force -p:Configuration=Release @outerProperties
    if ($LASTEXITCODE -ne 0) { throw 'Installer locked restore failed.' }
    & dotnet publish $setupProject -c Release -r win-x64 --self-contained true --no-restore `
        -p:PublishSingleFile=true -p:DebugSymbols=false -p:DebugType=None `
        -p:CopyOutputSymbolsToPublishDirectory=false @outerProperties -o $outerOut
    if ($LASTEXITCODE -ne 0) { throw 'Installer publish failed.' }
    Assert-ExactDirectoryEntries $outerOut @('VaultDrop.Setup.exe') 'installer'
    $outerAssembly = Join-Path $outer 'obj\VaultDrop.Setup\Release\net10.0-windows\win-x64\VaultDrop.Setup.dll'
    Assert-EmbeddedPayload $outerAssembly 'VaultDrop.Install.Desktop' 'VaultDrop.Desktop.SHA256' $desktopPath
    Assert-EmbeddedPayload $outerAssembly 'VaultDrop.Install.Uninstaller' 'VaultDrop.Uninstaller.SHA256' $setupPayloadPath
    Assert-EmbeddedPayload $outerAssembly 'VaultDrop.Install.Notices' 'VaultDrop.Notices.SHA256' $noticesPath
    Assert-EmbeddedPayload $outerAssembly 'VaultDrop.Setup.Payload.VaultDrop.Broker.exe' 'VaultDrop.EmbeddedBroker.SHA256' $brokerPayloadPath

    $appPath = Join-Path $outerOut 'VaultDrop.Setup.exe'
    $props = [xml](Get-Content (Join-Path $repoRoot 'Directory.Build.props') -Raw)
    $version = $props.Project.PropertyGroup[0].Version
    if ($version -notmatch '^\d+\.\d+\.\d+(-beta\.\d+)?$') { throw 'Invalid version.' }
    foreach ($binary in @($appPath, $desktopPath, $setupPayloadPath, $brokerPayloadPath)) {
        $info = [Diagnostics.FileVersionInfo]::GetVersionInfo($binary)
        if ($info.ProductVersion -cne $version -or $info.FileVersion -cne $props.Project.PropertyGroup[0].FileVersion) {
            throw "Version mismatch: $binary"
        }
    }
    $fileName = "VaultDrop-$version-win-x64.exe"
    $checksumPath = Join-Path $outer "$fileName.sha256"
    $hash = (Get-FileHash -LiteralPath $appPath -Algorithm SHA256).Hash
    $expectedChecksumLine = "$hash *$fileName"
    Set-Content -LiteralPath $checksumPath -Value $expectedChecksumLine -Encoding ascii
    $checksumLines = @(Get-Content -LiteralPath $checksumPath)
    if ($checksumLines.Count -ne 1 -or $checksumLines[0] -cne $expectedChecksumLine) {
        throw 'Generated release checksum is malformed.'
    }

    # Copy into an unguessable sibling directory, verify the copied bytes, then
    # rename within the destination parent. The release path never exists until
    # the fully verified directory can be materialised without overwriting it.
    $releaseParent = [System.IO.Path]::GetDirectoryName($releaseOut)
    [System.IO.Directory]::CreateDirectory($releaseParent) | Out-Null
    $materializeRoot = [System.IO.Path]::GetFullPath((Join-Path $releaseParent (
        '.VaultDrop-release-materialize-' +
        (New-VaultDropRandomToken -Length 24))))
    $releaseParentPrefix = $releaseParent.TrimEnd($trimChars) +
        [System.IO.Path]::DirectorySeparatorChar
    if (-not $materializeRoot.StartsWith(
            $releaseParentPrefix, [System.StringComparison]::OrdinalIgnoreCase) -or
        (Split-Path -Leaf $materializeRoot) -cnotmatch
            '^\.VaultDrop-release-materialize-[0-9A-F]{24}$' -or
        (Test-Path -LiteralPath $materializeRoot)) {
        throw "Refusing unsafe or reused release materialisation path: $materializeRoot"
    }
    [System.IO.Directory]::CreateDirectory($materializeRoot) | Out-Null

    $materializedAppPath = Join-Path $materializeRoot $fileName
    $materializedChecksumPath = Join-Path $materializeRoot "$fileName.sha256"
    Copy-Item -LiteralPath $appPath -Destination $materializedAppPath
    Copy-Item -LiteralPath $checksumPath -Destination $materializedChecksumPath
    $materializedNoticesPath = Join-Path $materializeRoot 'ThirdPartyNotices.txt'
    Copy-Item -LiteralPath $noticesPath -Destination $materializedNoticesPath
    $notes = Join-Path $repoRoot 'docs\Release-notes.md'
    if (-not ([IO.File]::ReadAllText($notes)).Contains($fileName)) { throw 'Release notes version mismatch.' }
    Copy-Item -LiteralPath $notes -Destination $materializeRoot
    $sums = foreach ($name in @($fileName, "$fileName.sha256", 'ThirdPartyNotices.txt', 'Release-notes.md')) {
        $digest = (Get-FileHash -LiteralPath (Join-Path $materializeRoot $name) -Algorithm SHA256).Hash
        "$digest *$name"
    }
    $sumFile = Join-Path $materializeRoot 'SHA256SUMS'
    Set-Content -LiteralPath $sumFile -Value $sums -Encoding ascii
    if ((Get-FileHash $notes).Hash -ne (Get-FileHash (Join-Path $materializeRoot 'Release-notes.md')).Hash -or
        (Compare-Object $sums (Get-Content $sumFile) -CaseSensitive)) { throw 'Release manifest mismatch.' }
    Assert-ExactDirectoryEntries $materializeRoot `
        @($fileName, "$fileName.sha256", 'ThirdPartyNotices.txt', 'Release-notes.md', 'SHA256SUMS') 'materialized release'

    if ((Get-FileHash -LiteralPath $noticesPath -Algorithm SHA256).Hash -cne
        (Get-FileHash -LiteralPath $materializedNoticesPath -Algorithm SHA256).Hash) {
        throw 'Materialized licence notices do not match the verified staging output.'
    }

    $stagedChecksumHash = (Get-FileHash -LiteralPath $checksumPath -Algorithm SHA256).Hash
    $materializedAppHash = (Get-FileHash -LiteralPath $materializedAppPath -Algorithm SHA256).Hash
    $materializedChecksumHash = (Get-FileHash `
        -LiteralPath $materializedChecksumPath -Algorithm SHA256).Hash
    $materializedChecksumLines = @(Get-Content -LiteralPath $materializedChecksumPath)
    if ($materializedAppHash -cne $hash -or
        $materializedChecksumHash -cne $stagedChecksumHash -or
        $materializedChecksumLines.Count -ne 1 -or
        $materializedChecksumLines[0] -cne $expectedChecksumLine) {
        throw 'Materialized release does not match the verified staging output.'
    }

    # Re-check immediately before materialisation. A source or evidence change
    # during the isolated build invalidates the receipt and leaves no release.
    Assert-VaultDropTestReceipt -RepositoryRoot $repoRoot `
        -ReceiptPath $TestReceiptPath | Out-Null
    if (Test-Path -LiteralPath $releaseOut) {
        throw "Release output already exists: $releaseOut"
    }
    [System.IO.Directory]::Move($materializeRoot, $releaseOut)
    $materializeRoot = $null
}
finally {
    try {
        if ($null -ne $materializeRoot -and (Test-Path -LiteralPath $materializeRoot)) {
            Remove-Item -LiteralPath $materializeRoot -Recurse -Force
        }
    }
    finally {
        if (Test-Path -LiteralPath $buildRoot) {
            Remove-Item -LiteralPath $buildRoot -Recurse -Force
        }
    }
}

Write-Host "Release verified: $releaseOut"
Write-Host "SHA-256: $hash"
