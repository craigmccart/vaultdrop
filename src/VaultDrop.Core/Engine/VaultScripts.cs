using VaultDrop.Core.Broker;

namespace VaultDrop.Core.Engine;

/// <summary>
/// Pure builders for the PowerShell/diskpart scripts VaultDrop runs.
/// Design rule: the app wraps documented Microsoft commands and never
/// implements crypto. No builder accepts a secret; generated-password scripts
/// read a fixed-size binary value from stdin inside the child process.
/// </summary>
public static class VaultScripts
{
    private static string Q(string s) => "'" + s.Replace("'", "''") + "'";

    private const string ReadExternalKeyFromStandardInput = """
  $inputStream = [Console]::OpenStandardInput()
  $inputOffset = 0
  while ($inputOffset -lt $externalKey.Length) {
    $inputCount = $inputStream.Read(
      $externalKey, $inputOffset, $externalKey.Length - $inputOffset)
    if ($inputCount -le 0) { throw 'The device key must be exactly 32 bytes.' }
    $inputOffset += $inputCount
  }
  if ($inputStream.ReadByte() -ne -1) {
    throw 'The device key must be exactly 32 bytes.'
  }
""";

    private const string ReadLegacyPasswordFromStandardInput = """
  $inputStream = [Console]::OpenStandardInput()
  $inputOffset = 0
  while ($inputOffset -lt $passwordBytes.Length) {
    $inputCount = $inputStream.Read(
      $passwordBytes, $inputOffset, $passwordBytes.Length - $inputOffset)
    if ($inputCount -le 0) {
      throw 'The device password must be exactly 64 uppercase hexadecimal characters.'
    }
    $inputOffset += $inputCount
  }
  if ($inputStream.ReadByte() -ne -1) {
    throw 'The device password must be exactly 64 uppercase hexadecimal characters.'
  }
  for ($passwordIndex = 0; $passwordIndex -lt $passwordBytes.Length; $passwordIndex++) {
    $passwordByte = $passwordBytes[$passwordIndex]
    if (-not (($passwordByte -ge 48 -and $passwordByte -le 57) -or
              ($passwordByte -ge 65 -and $passwordByte -le 70))) {
      throw 'The device password must be exactly 64 uppercase hexadecimal characters.'
    }
    $passwordSecureString.AppendChar([char]$passwordByte)
  }
  $passwordByte = 0
  $passwordSecureString.MakeReadOnly()
""";

    private const string StrictWmiReaders = """
function Read-VaultDropWmiUInt32 {
  param([object]$Result, [string]$PropertyName, [string]$Operation)
  if ($null -eq $Result) {
    throw ("{0} returned no WMI result." -f $Operation)
  }
  $property = $Result.PSObject.Properties[$PropertyName]
  if ($null -eq $property -or $null -eq $property.Value) {
    throw ("{0} returned malformed WMI output: {1} is missing." -f $Operation, $PropertyName)
  }
  try {
    $number = [uint64]$property.Value
  } catch {
    throw ("{0} returned malformed WMI output: {1} is not an unsigned integer." -f $Operation, $PropertyName)
  }
  if ($number -gt [uint32]::MaxValue) {
    throw ("{0} returned malformed WMI output: {1} is outside UInt32." -f $Operation, $PropertyName)
  }
  return [uint32]$number
}
""";

    public static string Status(string vhdPath) => $@"
$ErrorActionPreference = 'Stop'
$img = Get-DiskImage -ImagePath {Q(vhdPath)} -ErrorAction Stop
if (-not $img -or -not $img.Attached) {{ @{{ state = 'Locked' }} | ConvertTo-Json -Compress; exit 0 }}
$part = $img | Get-Disk | Get-Partition | Where-Object DriveLetter | Select-Object -First 1
if (-not $part) {{ @{{ state = 'MountedLocked'; drive = $null }} | ConvertTo-Json -Compress; exit 0 }}
$mp = ""$($part.DriveLetter):""
$blv = Get-BitLockerVolume -MountPoint $mp -ErrorAction Stop
if ($blv -and $blv.LockStatus -eq 'Unlocked') {{
  $vol = Get-Volume -DriveLetter $part.DriveLetter
  @{{ state = 'Unlocked'; drive = $mp; freeBytes = [long]$vol.SizeRemaining }} | ConvertTo-Json -Compress
}} else {{
  @{{ state = 'MountedLocked'; drive = $mp }} | ConvertTo-Json -Compress
}}";

    /// <summary>
    /// Attaches the image WITHOUT a drive letter and returns the volume path to
    /// unlock against. A locked volume that has a drive letter makes Windows
    /// raise its own BitLocker prompt, competing with ours for the password, so
    /// the letter is only assigned after unlocking (see <see cref="AssignDriveLetter"/>).
    /// </summary>
    public static string Mount(string vhdPath) => $@"
$ErrorActionPreference = 'Stop'
$img = Get-DiskImage -ImagePath {Q(vhdPath)} -ErrorAction SilentlyContinue
if (-not $img -or -not $img.Attached) {{
  Mount-DiskImage -ImagePath {Q(vhdPath)} -NoDriveLetter | Out-Null
}}
$disk = Get-DiskImage -ImagePath {Q(vhdPath)} | Get-Disk
$part = $disk | Get-Partition | Where-Object {{ $_.Type -ne 'Reserved' }} | Select-Object -First 1
if (-not $part) {{ throw 'The vault has no usable partition.' }}
$volume = $part.AccessPaths | Where-Object {{ $_ -like '\\?\Volume*' }} | Select-Object -First 1
if (-not $volume) {{ throw 'Could not resolve the vault volume path.' }}
$letter = if ($part.DriveLetter) {{ ""$($part.DriveLetter):"" }} else {{ $null }}
@{{ mountPoint = $volume; drive = $letter }} | ConvertTo-Json -Compress";

    /// <summary>
    /// Gives the now-unlocked volume a free drive letter. Split from Mount so a
    /// locked volume is never lettered, which is what triggers the Windows prompt.
    /// </summary>
    public static string AssignDriveLetter(string vhdPath) => $@"
$ErrorActionPreference = 'Stop'
$disk = Get-DiskImage -ImagePath {Q(vhdPath)} | Get-Disk
$part = $disk | Get-Partition | Where-Object {{ $_.Type -ne 'Reserved' }} | Select-Object -First 1
if (-not $part.DriveLetter) {{
  $used = (Get-PSDrive -PSProvider FileSystem).Name
  $free = (68..90 | ForEach-Object {{ [char]$_ }} | Where-Object {{ ""$_"" -notin $used }} | Select-Object -First 1)
  if (-not $free) {{ throw 'No free drive letter available.' }}
  $part | Set-Partition -NewDriveLetter $free
  $part = Get-Partition -DiskNumber $disk.Number -PartitionNumber $part.PartitionNumber
}}
@{{ drive = ""$($part.DriveLetter):"" }} | ConvertTo-Json -Compress";

    public static string Unlock(string mountPoint) => $@"
$ErrorActionPreference = 'Stop'
$passwordBytes = [byte[]]::new(64)
$passwordSecureString = [Security.SecureString]::new()
try {{
{ReadLegacyPasswordFromStandardInput}
  # Already unlocked is success, not failure: the user may have answered
  # Windows' own prompt first, and re-unlocking would otherwise error.
  $blv = Get-BitLockerVolume -MountPoint {Q(mountPoint)} -ErrorAction SilentlyContinue
  if ($blv -and $blv.LockStatus -eq 'Unlocked') {{
    @{{ ok = $true; alreadyUnlocked = $true }} | ConvertTo-Json -Compress
  }} else {{
    Unlock-BitLocker -MountPoint {Q(mountPoint)} -Password $passwordSecureString | Out-Null
    @{{ ok = $true }} | ConvertTo-Json -Compress
  }}
}} finally {{
  $passwordSecureString.Dispose()
  [Array]::Clear($passwordBytes, 0, $passwordBytes.Length)
}}";

    /// <summary>
    /// Compatibility-only input for manually entered passwords. The broker's
    /// generated 64-character device secret never reaches this script.
    /// </summary>
    internal static string UnlockWithTextPassword(string mountPoint) => $@"
$ErrorActionPreference = 'Stop'
$pw = [Console]::In.ReadLine()
$sec = ConvertTo-SecureString -String $pw -AsPlainText -Force
$pw = $null
try {{
  $blv = Get-BitLockerVolume -MountPoint {Q(mountPoint)} -ErrorAction SilentlyContinue
  if ($blv -and $blv.LockStatus -eq 'Unlocked') {{
    @{{ ok = $true; alreadyUnlocked = $true }} | ConvertTo-Json -Compress
  }} else {{
    Unlock-BitLocker -MountPoint {Q(mountPoint)} -Password $sec | Out-Null
    @{{ ok = $true }} | ConvertTo-Json -Compress
  }}
}} finally {{
  $sec.Dispose()
}}";

    public static string UnlockWithRecovery(string mountPoint) => $@"
$ErrorActionPreference = 'Stop'
$recovery = [Console]::In.ReadLine()
$blv = Get-BitLockerVolume -MountPoint {Q(mountPoint)} -ErrorAction SilentlyContinue
if ($blv -and $blv.LockStatus -eq 'Unlocked') {{
  @{{ ok = $true; alreadyUnlocked = $true }} | ConvertTo-Json -Compress
  exit 0
}}
Unlock-BitLocker -MountPoint {Q(mountPoint)} -RecoveryPassword $recovery | Out-Null
$recovery = $null
@{{ ok = $true }} | ConvertTo-Json -Compress";

    public static string AddPasswordProtector(string mountPoint) => $@"
$ErrorActionPreference = 'Stop'
$passwordBytes = [byte[]]::new(64)
$passwordSecureString = [Security.SecureString]::new()
try {{
{ReadLegacyPasswordFromStandardInput}
  $before = @((Get-BitLockerVolume -MountPoint {Q(mountPoint)}).KeyProtector.KeyProtectorId)
  $blv = Add-BitLockerKeyProtector -MountPoint {Q(mountPoint)} -PasswordProtector -Password $passwordSecureString
  $kp = $blv.KeyProtector | Where-Object {{
    $_.KeyProtectorType -eq 'Password' -and $_.KeyProtectorId -notin $before
  }} | Select-Object -Last 1
  if (-not $kp) {{ throw 'BitLocker did not return the new device protector ID.' }}
  @{{ deviceProtectorId = ""$($kp.KeyProtectorId)"" }} | ConvertTo-Json -Compress
}} finally {{
  $passwordSecureString.Dispose()
  [Array]::Clear($passwordBytes, 0, $passwordBytes.Length)
}}";

    /// <summary>Compatibility-only path for a manually entered password.</summary>
    internal static string AddPasswordProtectorWithTextPassword(string mountPoint) => $@"
$ErrorActionPreference = 'Stop'
$pw = [Console]::In.ReadLine()
$sec = ConvertTo-SecureString -String $pw -AsPlainText -Force
$pw = $null
try {{
  $before = @((Get-BitLockerVolume -MountPoint {Q(mountPoint)}).KeyProtector.KeyProtectorId)
  $blv = Add-BitLockerKeyProtector -MountPoint {Q(mountPoint)} -PasswordProtector -Password $sec
  $kp = $blv.KeyProtector | Where-Object {{
    $_.KeyProtectorType -eq 'Password' -and $_.KeyProtectorId -notin $before
  }} | Select-Object -Last 1
  if (-not $kp) {{ throw 'BitLocker did not return the new device protector ID.' }}
  @{{ deviceProtectorId = ""$($kp.KeyProtectorId)"" }} | ConvertTo-Json -Compress
}} finally {{
  $sec.Dispose()
}}";

    /// <summary>
    /// Adds a unique 256-bit external-key protector without ever writing the
    /// bearer key to a .bek file. The key is supplied as exactly 32 raw bytes on
    /// stdin and cleared from the PowerShell byte array before the process exits.
    /// </summary>
    public static string AddExternalKeyProtector(string mountPoint) => $@"
$ErrorActionPreference = 'Stop'
{StrictWmiReaders}
$externalKey = [byte[]]::new(32)
try {{
{ReadExternalKeyFromStandardInput}

  $mountPoint = {Q(mountPoint)}
  $volumes = @(Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName 'Win32_EncryptableVolume' -ErrorAction Stop)
  if ($mountPoint -match '^[A-Za-z]:\\?$') {{
    $driveLetter = $mountPoint.Substring(0, 2).ToUpperInvariant()
    $matches = @($volumes | Where-Object {{ $_.DriveLetter -and $_.DriveLetter.ToUpperInvariant() -eq $driveLetter }})
  }} else {{
    $volumePath = $mountPoint.TrimEnd('\')
    $matches = @($volumes | Where-Object {{ $_.DeviceID -and $_.DeviceID.TrimEnd('\') -eq $volumePath }})
  }}
  if ($matches.Count -ne 1) {{ throw ""Expected one BitLocker volume but found $($matches.Count)."" }}

  $sha256 = [Security.Cryptography.SHA256]::Create()
  $fingerprintBytes = $null
  try {{
    $fingerprintBytes = $sha256.ComputeHash($externalKey)
    $fingerprint = [BitConverter]::ToString($fingerprintBytes).Replace('-', '')
  }} finally {{
    $sha256.Dispose()
    if ($fingerprintBytes) {{ [Array]::Clear($fingerprintBytes, 0, $fingerprintBytes.Length) }}
  }}
  $friendlyName = ""VaultDrop:VDEK1:$fingerprint""

  $listed = Invoke-CimMethod -InputObject $matches[0] -MethodName 'GetKeyProtectors' -Arguments @{{ KeyProtectorType = [uint32]2 }} -ErrorAction Stop
  $listedReturnValue = Read-VaultDropWmiUInt32 $listed 'ReturnValue' 'GetKeyProtectors'
  if ($listedReturnValue -ne 0) {{
    throw (""BitLocker could not list existing device protectors (0x{{0:X8}})."" -f $listedReturnValue)
  }}
  $listedIdsProperty = $listed.PSObject.Properties['VolumeKeyProtectorID']
  if ($null -eq $listedIdsProperty) {{
    throw 'GetKeyProtectors returned malformed WMI output: VolumeKeyProtectorID is missing.'
  }}
  $matchingProtectorIds = @()
  foreach ($candidateId in @($listedIdsProperty.Value)) {{
    $friendly = Invoke-CimMethod -InputObject $matches[0] -MethodName 'GetKeyProtectorFriendlyName' -Arguments @{{ VolumeKeyProtectorID = ""$candidateId"" }} -ErrorAction Stop
    $friendlyReturnValue = Read-VaultDropWmiUInt32 $friendly 'ReturnValue' 'GetKeyProtectorFriendlyName'
    if ($friendlyReturnValue -ne 0) {{
      throw (""BitLocker could not inspect an existing device protector (0x{{0:X8}})."" -f $friendlyReturnValue)
    }}
    $friendlyNameProperty = $friendly.PSObject.Properties['FriendlyName']
    if ($null -eq $friendlyNameProperty -or $null -eq $friendlyNameProperty.Value) {{
      throw 'GetKeyProtectorFriendlyName returned malformed WMI output: FriendlyName is missing.'
    }}
    if ([string]$friendlyNameProperty.Value -ceq $friendlyName) {{
      $matchingProtectorIds += ""$candidateId""
    }}
  }}
  if ($matchingProtectorIds.Count -gt 1) {{
    throw 'BitLocker returned more than one protector for this device-key fingerprint.'
  }}

  if ($matchingProtectorIds.Count -eq 1) {{
    $protectorId = $matchingProtectorIds[0]
    if ($protectorId -notmatch '^\{{[0-9A-Fa-f]{{8}}-[0-9A-Fa-f]{{4}}-[0-9A-Fa-f]{{4}}-[0-9A-Fa-f]{{4}}-[0-9A-Fa-f]{{12}}\}}$') {{
      throw 'BitLocker returned an invalid existing device protector ID.'
    }}
    @{{ deviceProtectorId = $protectorId; returnValue = [uint32]0; reused = $true }} | ConvertTo-Json -Compress
  }} else {{
    $arguments = @{{ FriendlyName = $friendlyName; ExternalKey = $externalKey }}
    $result = Invoke-CimMethod -InputObject $matches[0] -MethodName 'ProtectKeyWithExternalKey' -Arguments $arguments -ErrorAction Stop
    $resultReturnValue = Read-VaultDropWmiUInt32 $result 'ReturnValue' 'ProtectKeyWithExternalKey'
    if ($resultReturnValue -ne 0) {{
      throw (""BitLocker rejected the device protector (0x{{0:X8}})."" -f $resultReturnValue)
    }}
    $protectorIdProperty = $result.PSObject.Properties['VolumeKeyProtectorID']
    if ($null -eq $protectorIdProperty -or $null -eq $protectorIdProperty.Value) {{
      throw 'ProtectKeyWithExternalKey returned malformed WMI output: VolumeKeyProtectorID is missing.'
    }}
    $protectorId = [string]$protectorIdProperty.Value
    if ($protectorId -notmatch '^\{{[0-9A-Fa-f]{{8}}-[0-9A-Fa-f]{{4}}-[0-9A-Fa-f]{{4}}-[0-9A-Fa-f]{{4}}-[0-9A-Fa-f]{{12}}\}}$') {{
      throw 'BitLocker did not return a valid device protector ID.'
    }}
    @{{ deviceProtectorId = $protectorId; returnValue = [uint32]0; reused = $false }} | ConvertTo-Json -Compress
  }}
}} finally {{
  if ($externalKey) {{ [Array]::Clear($externalKey, 0, $externalKey.Length) }}
  $externalKey = $null
}}";

    /// <summary>
    /// Unlocks with a caller-owned 256-bit external key held only in memory.
    /// WMI rejection is returned as data so the engine can distinguish a wrong
    /// device secret from a script/process failure.
    /// </summary>
    public static string UnlockWithExternalKey(string mountPoint) => $@"
$ErrorActionPreference = 'Stop'
{StrictWmiReaders}
$externalKey = [byte[]]::new(32)
try {{
{ReadExternalKeyFromStandardInput}

  $mountPoint = {Q(mountPoint)}
  $volumes = @(Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName 'Win32_EncryptableVolume' -ErrorAction Stop)
  if ($mountPoint -match '^[A-Za-z]:\\?$') {{
    $driveLetter = $mountPoint.Substring(0, 2).ToUpperInvariant()
    $matches = @($volumes | Where-Object {{ $_.DriveLetter -and $_.DriveLetter.ToUpperInvariant() -eq $driveLetter }})
  }} else {{
    $volumePath = $mountPoint.TrimEnd('\')
    $matches = @($volumes | Where-Object {{ $_.DeviceID -and $_.DeviceID.TrimEnd('\') -eq $volumePath }})
  }}
  if ($matches.Count -ne 1) {{ throw ""Expected one BitLocker volume but found $($matches.Count)."" }}

  $status = Invoke-CimMethod -InputObject $matches[0] -MethodName 'GetLockStatus' -ErrorAction Stop
  $statusReturnValue = Read-VaultDropWmiUInt32 $status 'ReturnValue' 'GetLockStatus'
  if ($statusReturnValue -ne 0) {{
    throw (""BitLocker could not read the vault lock state (0x{{0:X8}})."" -f $statusReturnValue)
  }}
  $initialLockStatus = Read-VaultDropWmiUInt32 $status 'LockStatus' 'GetLockStatus'
  if ($initialLockStatus -notin @([uint32]0, [uint32]1)) {{
    throw ""GetLockStatus returned an unsupported lock state: $initialLockStatus.""
  }}
  $alreadyUnlocked = $initialLockStatus -eq 0
  if ($alreadyUnlocked) {{
    $returnValue = [uint32]0
  }} else {{
    $arguments = @{{ ExternalKey = $externalKey }}
    $result = Invoke-CimMethod -InputObject $matches[0] -MethodName 'UnlockWithExternalKey' -Arguments $arguments -ErrorAction Stop
    $returnValue = Read-VaultDropWmiUInt32 $result 'ReturnValue' 'UnlockWithExternalKey'
  }}

  $protectorId = $null
  if ($returnValue -eq 0) {{
    $verified = Invoke-CimMethod -InputObject $matches[0] -MethodName 'GetLockStatus' -ErrorAction Stop
    $verifiedReturnValue = Read-VaultDropWmiUInt32 $verified 'ReturnValue' 'GetLockStatus verification'
    $verifiedLockStatus = Read-VaultDropWmiUInt32 $verified 'LockStatus' 'GetLockStatus verification'
    if ($verifiedReturnValue -ne 0 -or $verifiedLockStatus -notin @([uint32]0, [uint32]1)) {{
      throw 'BitLocker returned malformed lock-state verification output.'
    }}
    if ($verifiedLockStatus -ne 0) {{
      throw 'BitLocker reported success, but the vault is not verifiably unlocked.'
    }}

    $sha256 = [Security.Cryptography.SHA256]::Create()
    $fingerprintBytes = $null
    try {{
      $fingerprintBytes = $sha256.ComputeHash($externalKey)
      $fingerprint = [BitConverter]::ToString($fingerprintBytes).Replace('-', '')
    }} finally {{
      $sha256.Dispose()
      if ($fingerprintBytes) {{ [Array]::Clear($fingerprintBytes, 0, $fingerprintBytes.Length) }}
    }}
    $friendlyName = ""VaultDrop:VDEK1:$fingerprint""
    $listed = Invoke-CimMethod -InputObject $matches[0] -MethodName 'GetKeyProtectors' -Arguments @{{ KeyProtectorType = [uint32]2 }} -ErrorAction Stop
    $listedReturnValue = Read-VaultDropWmiUInt32 $listed 'ReturnValue' 'GetKeyProtectors'
    if ($listedReturnValue -ne 0) {{
      throw (""BitLocker could not list device protectors after unlock (0x{{0:X8}})."" -f $listedReturnValue)
    }}
    $listedIdsProperty = $listed.PSObject.Properties['VolumeKeyProtectorID']
    if ($null -eq $listedIdsProperty) {{
      throw 'GetKeyProtectors returned malformed WMI output: VolumeKeyProtectorID is missing.'
    }}
    $matchingProtectorIds = @()
    foreach ($candidateId in @($listedIdsProperty.Value)) {{
      $friendly = Invoke-CimMethod -InputObject $matches[0] -MethodName 'GetKeyProtectorFriendlyName' -Arguments @{{ VolumeKeyProtectorID = ""$candidateId"" }} -ErrorAction Stop
      $friendlyReturnValue = Read-VaultDropWmiUInt32 $friendly 'ReturnValue' 'GetKeyProtectorFriendlyName'
      if ($friendlyReturnValue -ne 0) {{
        throw (""BitLocker could not inspect a device protector after unlock (0x{{0:X8}})."" -f $friendlyReturnValue)
      }}
      $friendlyNameProperty = $friendly.PSObject.Properties['FriendlyName']
      if ($null -eq $friendlyNameProperty -or $null -eq $friendlyNameProperty.Value) {{
        throw 'GetKeyProtectorFriendlyName returned malformed WMI output: FriendlyName is missing.'
      }}
      if ([string]$friendlyNameProperty.Value -ceq $friendlyName) {{
        $matchingProtectorIds += ""$candidateId""
      }}
    }}
    if ($matchingProtectorIds.Count -ne 1) {{
      throw ""Expected one protector for this device-key fingerprint but found $($matchingProtectorIds.Count).""
    }}
    $protectorId = $matchingProtectorIds[0]
    if ($protectorId -notmatch '^\{{[0-9A-Fa-f]{{8}}-[0-9A-Fa-f]{{4}}-[0-9A-Fa-f]{{4}}-[0-9A-Fa-f]{{4}}-[0-9A-Fa-f]{{12}}\}}$') {{
      throw 'BitLocker returned an invalid device protector ID after unlock.'
    }}
  }}
  @{{ ok = ($returnValue -eq 0); alreadyUnlocked = $alreadyUnlocked; returnValue = $returnValue; deviceProtectorId = $protectorId }} | ConvertTo-Json -Compress
}} finally {{
  if ($externalKey) {{ [Array]::Clear($externalKey, 0, $externalKey.Length) }}
  $externalKey = $null
}}";

    public static string GetProvisioningProtectors(string mountPoint) => $@"
$ErrorActionPreference = 'Stop'
$blv = Get-BitLockerVolume -MountPoint {Q(mountPoint)} -ErrorAction Stop
$device = @($blv.KeyProtector | Where-Object {{ $_.KeyProtectorType -eq 'Password' }})
if ($device.Count -ne 1) {{ throw ""Expected one device protector but found $($device.Count)."" }}
$recovery = @($blv.KeyProtector | Where-Object {{
  $_.KeyProtectorType -eq 'RecoveryPassword' -and -not [string]::IsNullOrWhiteSpace($_.RecoveryPassword)
}}) | Select-Object -First 1
$recoveryPassword = $null
$recoveryProtectorId = $null
if ($recovery) {{
  $recoveryPassword = $recovery.RecoveryPassword
  $recoveryProtectorId = ""$($recovery.KeyProtectorId)""
}}
@{{
  deviceProtectorId = ""$($device[0].KeyProtectorId)""
  recoveryPassword = $recoveryPassword
  recoveryProtectorId = $recoveryProtectorId
}} | ConvertTo-Json -Compress";

    public static string AddRecoveryProtector(string mountPoint) => $@"
$ErrorActionPreference = 'Stop'
$before = @((Get-BitLockerVolume -MountPoint {Q(mountPoint)}).KeyProtector.KeyProtectorId)
$blv = Add-BitLockerKeyProtector -MountPoint {Q(mountPoint)} -RecoveryPasswordProtector
$kp = $blv.KeyProtector | Where-Object {{
  $_.KeyProtectorType -eq 'RecoveryPassword' -and $_.KeyProtectorId -notin $before
}} | Select-Object -Last 1
if (-not $kp -or [string]::IsNullOrWhiteSpace($kp.RecoveryPassword)) {{
  throw 'BitLocker did not return the new recovery protector.'
}}
@{{ recoveryPassword = $kp.RecoveryPassword; recoveryProtectorId = ""$($kp.KeyProtectorId)"" }} | ConvertTo-Json -Compress";

    public static string GetKeyProtectors(string mountPoint) => $@"
$ErrorActionPreference = 'Stop'
$blv = Get-BitLockerVolume -MountPoint {Q(mountPoint)} -ErrorAction Stop
$items = @($blv.KeyProtector | ForEach-Object {{
  [pscustomobject]@{{ id = ""$($_.KeyProtectorId)""; type = ""$($_.KeyProtectorType)"" }}
}})
ConvertTo-Json -InputObject $items -Compress";

    public static string RemoveKeyProtector(string mountPoint, string protectorId)
    {
        if (!Guid.TryParseExact(protectorId, "B", out _))
            throw new ArgumentException("The BitLocker protector ID is invalid.", nameof(protectorId));
        return $@"
$ErrorActionPreference = 'Stop'
$blv = Get-BitLockerVolume -MountPoint {Q(mountPoint)} -ErrorAction Stop
$protector = $blv.KeyProtector | Where-Object {{ $_.KeyProtectorId -eq {Q(protectorId)} }} | Select-Object -First 1
if ($protector) {{
  if ($protector.KeyProtectorType -notin @('Password', 'ExternalKey')) {{ throw 'Only a VaultDrop device protector can be retired.' }}
  $recovery = @($blv.KeyProtector | Where-Object {{ $_.KeyProtectorType -eq 'RecoveryPassword' }})
  if ($recovery.Count -lt 1) {{ throw 'VaultDrop will not retire a device protector unless a recovery protector remains.' }}
  Remove-BitLockerKeyProtector -MountPoint {Q(mountPoint)} -KeyProtectorId $protector.KeyProtectorId | Out-Null
}}
@{{ ok = $true }} | ConvertTo-Json -Compress";
    }

    public static string Lock(string mountPoint, string vhdPath) => $@"
$ErrorActionPreference = 'Stop'
try {{
  $blv = Get-BitLockerVolume -MountPoint {Q(mountPoint)} -ErrorAction Stop
  if ($blv.LockStatus -eq 'Unlocked') {{ Lock-BitLocker -MountPoint {Q(mountPoint)} -ForceDismount | Out-Null }}
}} catch {{
  # No BitLocker volume at that mount point (never encrypted, or already gone).
  # Detaching the image below is still the right thing to do.
}}
Dismount-DiskImage -ImagePath {Q(vhdPath)} | Out-Null
@{{ ok = $true }} | ConvertTo-Json -Compress";

    /// <summary>Detach only, for cleanup paths where no drive letter is known.</summary>
    public static string Detach(string vhdPath) => $@"
$ErrorActionPreference = 'Stop'
Dismount-DiskImage -ImagePath {Q(vhdPath)} | Out-Null
@{{ ok = $true }} | ConvertTo-Json -Compress";

    public static string DiskpartCreate(string vhdPath, int sizeMb)
    {
        vhdPath = VaultPathPolicy.Validate(vhdPath);

        return $"create vdisk file=\"{vhdPath}\" maximum={sizeMb} type=expandable\r\n" +
               $"select vdisk file=\"{vhdPath}\"\r\n" +
               "attach vdisk\r\n";
    }

    public static string InitAndFormat(string vhdPath) => $@"
$ErrorActionPreference = 'Stop'
$disk = Get-DiskImage -ImagePath {Q(vhdPath)} | Get-Disk
if ($disk.PartitionStyle -eq 'RAW') {{ Initialize-Disk -Number $disk.Number -PartitionStyle GPT }}
$part = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
Format-Volume -DriveLetter $part.DriveLetter -FileSystem NTFS -NewFileSystemLabel 'VaultDrop' -Confirm:$false | Out-Null
@{{ drive = ""$($part.DriveLetter):"" }} | ConvertTo-Json -Compress";

    public static string EnableBitLocker(string mountPoint) => $@"
$ErrorActionPreference = 'Stop'
$passwordBytes = [byte[]]::new(64)
$passwordSecureString = [Security.SecureString]::new()
try {{
{ReadLegacyPasswordFromStandardInput}
  Enable-BitLocker -MountPoint {Q(mountPoint)} -EncryptionMethod XtsAes256 -UsedSpaceOnly -PasswordProtector -Password $passwordSecureString | Out-Null
  Add-BitLockerKeyProtector -MountPoint {Q(mountPoint)} -RecoveryPasswordProtector | Out-Null
  do {{ Start-Sleep -Milliseconds 500; $blv = Get-BitLockerVolume -MountPoint {Q(mountPoint)} }} while ($blv.EncryptionPercentage -lt 100)
  $recovery = $blv.KeyProtector | Where-Object {{ $_.KeyProtectorType -eq 'RecoveryPassword' }} | Select-Object -First 1
  $device = $blv.KeyProtector | Where-Object {{ $_.KeyProtectorType -eq 'Password' }} | Select-Object -First 1
  @{{ recoveryPassword = $recovery.RecoveryPassword; recoveryProtectorId = ""$($recovery.KeyProtectorId)""; deviceProtectorId = ""$($device.KeyProtectorId)"" }} | ConvertTo-Json -Compress
}} finally {{
  $passwordSecureString.Dispose()
  [Array]::Clear($passwordBytes, 0, $passwordBytes.Length)
}}";

    /// <summary>Compatibility-only path for smoke tests and manually entered passwords.</summary>
    internal static string EnableBitLockerWithTextPassword(string mountPoint) => $@"
$ErrorActionPreference = 'Stop'
$pw = [Console]::In.ReadLine()
$sec = ConvertTo-SecureString -String $pw -AsPlainText -Force
$pw = $null
try {{
  Enable-BitLocker -MountPoint {Q(mountPoint)} -EncryptionMethod XtsAes256 -UsedSpaceOnly -PasswordProtector -Password $sec | Out-Null
  Add-BitLockerKeyProtector -MountPoint {Q(mountPoint)} -RecoveryPasswordProtector | Out-Null
  do {{ Start-Sleep -Milliseconds 500; $blv = Get-BitLockerVolume -MountPoint {Q(mountPoint)} }} while ($blv.EncryptionPercentage -lt 100)
  $recovery = $blv.KeyProtector | Where-Object {{ $_.KeyProtectorType -eq 'RecoveryPassword' }} | Select-Object -First 1
  $device = $blv.KeyProtector | Where-Object {{ $_.KeyProtectorType -eq 'Password' }} | Select-Object -First 1
  @{{ recoveryPassword = $recovery.RecoveryPassword; recoveryProtectorId = ""$($recovery.KeyProtectorId)""; deviceProtectorId = ""$($device.KeyProtectorId)"" }} | ConvertTo-Json -Compress
}} finally {{
  $sec.Dispose()
}}";
}
