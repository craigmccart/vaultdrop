# Threat Model - Per-PC BitLocker external keys

_Date: Reviewed for source publication on 15 December 2026. Scope includes Windows Hello, recovery and multi-PC enrolment._

## 1. What we're building

**Components:** A standard-user WPF app, a LocalSystem broker service, Windows Hello signing, TPM or software-key protection, a BitLocker-encrypted VHDX, and one offline recovery route.

**Data we hold:** Dropped files and 2FA recovery codes are **secrets**. The original PC has a generated 256-bit legacy BitLocker password and each added PC has a random 256-bit BitLocker external key. Both values are **credential data** and are stored only in locally wrapped broker settings. The separate user recovery key is **credential data** and is exported once to a user-selected location. Windows Hello public keys, external-key fingerprints, protector IDs and vault paths are security metadata.

**Trust boundaries (data journeys):**

1. User to Windows Hello: Windows, not VaultDrop, collects the PIN, face or fingerprint and returns a signature.
2. Standard-user app to LocalSystem broker: a signed, one-use operation challenge crosses an authenticated named-pipe boundary.
3. Broker to TPM or software key store: the local external key is wrapped and unwrapped without being returned to the UI.
4. Broker to BitLocker: an external key crosses process memory and PowerShell standard input as exactly 32 raw bytes. The original PC's legacy device password follows the same route as exactly 64 uppercase-hex bytes. PowerShell builds the required `SecureString` one character at a time, without first creating a plaintext string. Mutable input buffers are cleared after use and no `.bek` bearer-key file is created.
5. Encrypted VHDX to the host drive or removable SSD: ciphertext is stored on media that may have no host BitLocker protection.
6. Broker to recovery export: the separate recovery key crosses into one owner-only file and is not acknowledged until durable delivery is proved.
7. Existing vault to a new PC: the user supplies the separate recovery key once, then the new PC adds and locally wraps its own 256-bit external-key protector.

## 2. What can go wrong

The main design error found by real Windows testing was treating BitLocker password protectors as per-device credentials. Windows permits only one password protector per volume. VaultDrop now keeps the initial password protector for existing-vault compatibility, keeps one separate user recovery protector, and gives every added PC its own 256-bit ExternalKey protector. Those external keys are passed directly to `Win32_EncryptableVolume` in memory. The stock PowerShell path is not used because it writes a portable `.bek` file.

The main abuse case is someone who steals both the VHDX and a usable unlock route, such as the recovery file or an enrolled PC. VaultDrop cannot make an already unlocked Windows session safe from malware running as that user.

## 3. Threats and what we're doing

| # | Threat | Severity | Mitigation | Effort | Disposition |
|---|--------|----------|------------|--------|-------------|
| 1 | A second PC enrolment tries to add another password protector and fails, leaving portability broken. | High | Use a distinct, cryptographically random 256-bit ExternalKey protector per added PC. Keep the separate user recovery protector. Cover the exact path with a real BitLocker smoke test. | M | Mitigate |
| 2 | VaultDrop removes the user recovery protector or another PC's protector by mistake. | High | Bind the local protector ID into authenticated broker settings, verify its type and exact ID before removal, allow only `Password` or `ExternalKey`, and refuse removal unless a `RecoveryPassword` protector remains. | M | Mitigate |
| 3 | A device external key leaks through arguments, logs, a temporary `.bek` file or the UI. | High | Generate it inside the broker, store only its wrapped form, pass exactly 32 raw bytes over standard input, zero mutable buffers, call WMI directly, and never create an external-key file. | M | Mitigate |
| 4 | A stolen recovery key bypasses Windows Hello on any PC. | High | State clearly that it is the break-glass root credential, export it transactionally, and tell the user to keep it away from the VHDX. Do not add a misleading offline MFA prompt. | S | Mitigate |
| 5 | An attacker replays a previous Hello approval after lock. | High | Use signed one-use challenges bound to operation and lock epoch, then consume them before verification. | M | Mitigate |
| 6 | Offline tampering replaces the broker or wrapped settings on a PC whose Windows drive is not encrypted. | High | Authenticate settings, pin embedded payload hashes, report actual host protection, and recommend BitLocker or Device Encryption. Without host encryption, physical offline tampering remains possible. | L | Accept with an explicit warning for unencrypted Windows drives |
| 7 | Forced sleep, hibernation or sudden power loss leaves an unlocked volume recoverable on an unencrypted host. | High | Hold an awake request, lock on session and power events, enforce broker leases, and fail-lock on disconnect. Firmware or forced power events remain outside the app's guarantee. | M | Accept - documented platform limit |
| 8 | More enrolled PCs create more independent routes to the vault. | Medium | Give each PC a separate protector ID, never reuse a device secret, and document that lost-device revocation needs an enrolled-device management surface before public beta. | M | Defer - before public beta |
| 9 | An unsigned free build is replaced or triggers confusing Windows warnings. | Medium | Publish a checksum, verify embedded payload hashes and describe the expected Unknown publisher warning. Code signing remains a paid release improvement. | S | Accept - free development build |
| 10 | Move mode is mistaken for secure erasure on an SSD. | Medium | Label it ordinary deletion, verify the encrypted copy before deletion, and keep Copy as the default. | S | Mitigate |
| 11 | The original PC's generated BitLocker password survives in immutable .NET or PowerShell strings and is later recovered from memory, a pagefile or crash dump. | Medium | Keep the production broker path in mutable character memory, validate exactly 64 uppercase-hex characters, send 64 raw bytes over standard input, build the BitLocker `SecureString` with `AppendChar`, and clear or dispose every owned buffer in `finally`. The compatibility `SecureString` API remains outside the production broker path. | S | Mitigate |

## 4. Public source preview

A public checkout contains the app, its privileged service, build scripts and
test fixtures. Examples must be synthetic. Keep recovery material, diagnostics,
vault files and credentials out of issues, contributions and CI logs. Use
[private vulnerability reporting](SECURITY.md) for sensitive reports.

The Windows CI job has read-only repository permissions and runs the locked
restore, build, unit tests and packaging guard checks. These checks cannot
verify the installed service, a real Windows Hello prompt or physical media.
The project has not had an independent security audit.

## 5. Evidence and remaining work

- The maintainer has used Windows Hello on a second PC and confirmed recovery
  and re-enrolment on an existing vault. These checks do not cover every
  scenario in the [manual test plan](docs/testing.md).
- An earlier BitLocker smoke run exercised independent device keys and
  retirement. Repeat all four layers on the final source before packaging.
- Move the self-contained app, setup and service to a supported .NET runtime.
  Test how an existing service is upgraded and removed without losing vault access.
- A readable list of enrolled devices and a way to revoke a lost device are
  still needed before public beta. Keep track of every enrolled PC.

Review this model again when protector types, recovery, device management,
distribution or sync behaviour changes.
