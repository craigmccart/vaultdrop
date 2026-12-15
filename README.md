<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/vaultdrop-logo-dark.svg">
  <img src="assets/vaultdrop-logo-light.svg" alt="VaultDrop" height="64">
</picture>

[![Windows CI](https://github.com/craigmccart/vaultdrop/actions/workflows/ci.yml/badge.svg)](https://github.com/craigmccart/vaultdrop/actions/workflows/ci.yml)
[![Licence](https://img.shields.io/badge/licence-MIT-d37945?style=flat-square)](LICENSE)
[![Status](https://img.shields.io/badge/status-source%20preview-34393e?style=flat-square)](#try-the-source)

> Drop files into a local BitLocker vault. Approve access with Windows Hello.

![VaultDrop vault door and the message “A vault for your 2FA backup codes.”](assets/vaultdrop-hero.png)

VaultDrop is a Windows desktop app for files like 2FA backup codes, scanned documents and emergency contacts. It stores them in a standard BitLocker-encrypted virtual disk (`.vhdx`). You can open the disk in Explorer and recover it with Windows even if VaultDrop disappears.

**Source preview.** The project is open for review and testing with disposable files. There is no supported Windows download yet. The current build targets [.NET 8, which reached end of support on 10 November 2026](https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core). A supported runtime and a fresh full BitLocker test are still due before a binary release. VaultDrop has not had an independent security audit.

## What happens when you drop a file?

1. Drop files or folders onto the window, or select **Choose files**. If the vault is locked, approve the Windows Hello prompt.
2. VaultDrop copies each file and compares the SHA-256 hashes. **The original stays where it was by default**, including in Downloads. Move mode deletes verified originals using ordinary file deletion. Traces can remain on an SSD.
3. Press Enter or double-click an item to reveal it in Explorer. The contents list shows names, sizes and dates. VaultDrop never launches a file.
4. Use **Lock Now** or let the inactivity timer lock and detach the disk. Activity in VaultDrop resets the timer. Using Explorer does not. VaultDrop lets its own active transfers finish first.

| Locked | Unlocked |
| --- | --- |
| [![Choose files or unlock a locked vault](assets/screenshots/main-locked.png)](assets/screenshots/main-locked.png) | [![Vault contents and auto-lock countdown](assets/screenshots/main-unlocked.png)](assets/screenshots/main-unlocked.png) |

These are the WPF windows with example filenames and simulated vault states. Click either image for a larger view.

## Try the source

Use a Windows x64 test PC with BitLocker management, Windows Hello set up and the exact SDK in [global.json](global.json). The app targets Windows 10 and 11 Pro, Enterprise and Education. Windows Home lacks the required management features. A usable TPM and encryption on the Windows drive are strongly recommended.

For a first look, run the visual preview from PowerShell. It renders the windows with demo files and a simulated broker. It does not install a service, ask for Windows Hello or mount a real vault.

```powershell
git clone https://github.com/craigmccart/vaultdrop.git
cd vaultdrop
dotnet restore VaultDrop.sln --locked-mode -p:Configuration=Release
dotnet build VaultDrop.sln -c Release --no-restore
dotnet test tests\VaultDrop.Core.Tests -c Release --no-build
.\tests\VaultDrop.Preview\bin\Release\net8.0-windows\VaultDrop.Preview.exe "$PWD\TestResults\preview"
```

Open `TestResults\preview` for the images. Append `--extra` to the preview command for a long file list, protection details and a disconnected vault.

To test a real throwaway vault, start `.\src\VaultDrop\bin\Release\net8.0-windows\VaultDrop.exe` as your normal Windows user. Setup requests administrator approval to install a persistent LocalSystem service. The app is unsigned. Use a disposable test environment you can restore. Read the [recovery instructions](#recovery-and-another-pc) and [security limits](#security-limits) first.

## How the vault works

The disk uses BitLocker XTS-AES 256. Windows Hello approves access on an enrolled PC. Keep the separate 48-digit BitLocker recovery key somewhere safe.

The routine unlock path has four parts:

- The desktop app runs as the signed-in user. Normal launches do not need
  administrator rights.
- A LocalSystem service owns the privileged VHDX and BitLocker operations. Its
  named pipe accepts only the Windows account enrolled during setup.
- Windows Hello signs a short-lived, one-use challenge before the service can
  unwrap the device's random BitLocker secret. Hello is the local approval and
  authentication step. It is not the vault's encryption key or its backup.
- The random secret is wrapped by a non-exportable TPM key when a usable TPM is
  present. VaultDrop can fall back to the Windows software key store, with the
  reduced protection called out below. The secret is never shown to the user or
  returned to the desktop app.

## Recovery and another PC

BitLocker also creates a separate 48-digit recovery key. This is the
disaster-recovery route if Windows Hello is reset, the local machine key is
lost, Windows fails or the original PC dies.

- If Hello stops working on the original PC, open **Recovery** and enter the
  48-digit key. You can unlock once or use it to enrol a new Hello credential.
- To use the vault on another supported PC, connect or copy the locked VHDX,
  choose **Open an existing vault**, enter the recovery key, then approve the
  new PC's Windows Hello enrolment. VaultDrop adds that PC's protector without
  removing access from PCs already enrolled. There is no device list or lost-PC revocation screen yet.
- VaultDrop has no cloud account, key escrow or support back door. If every
  enrolled device is lost and the recovery key is also lost, the vault cannot
  be recovered.
- If the desktop app's local configuration is lost after setup, VaultDrop uses
  the broker's existing vault record. It will not pretend to export a new key.
  Setup asks you to prove the existing 48-digit key, then verifies the vault is
  locked before it can close.

Windows Hello and the recovery key are alternatives for different situations.
VaultDrop does not currently ask for a separate in-app MFA factor on every
unlock.

Keep the recovery key away from the VHDX. A password manager or printed copy is
the most portable option. The wizard can export a raw text copy only to NTFS or
ReFS, where it applies an owner-and-SYSTEM-only ACL. For a removable SSD, use
NTFS. The file is still plaintext, and its local Windows account SID may not
exist on another PC, so an administrator may need to take ownership before it
can be read there.

## Testing and packaging

Run `.\run-tests.ps1 -SkipSmoke` for the unattended checks. The full
`.\run-tests.ps1` also requires administrator approval for the disposable
BitLocker lifecycle. Only a complete passing run can authorise packaging.

```powershell
.\build-release.ps1 -TestReceiptPath .\TestResults\run-<printed-run-id>\receipt.json
```

The release script uses a fresh random build tree, locked-restores the complete
solution and audits direct and transitive packages. An unavailable audit feed or
any NuGet advisory stops the release without leaving an output folder. Setup and
Broker are embedded inside the single public executable, and their hashes are
checked before `VaultDrop.exe`, `ThirdPartyNotices.txt` and the SHA-256 file
appear at the requested destination. That embedded-payload check runs as
`tools\VaultDrop.ReleaseCheck`,
a small .NET program that compares three things which must agree: the bytes
actually embedded, the hash the assembly declares, and the standalone payload
the build produced. The script never overwrites a release. Stable source-path mapping
also makes the build reproducible from the same source, lock files and SDK. A
release additionally requires the fresh receipt printed by a full four-layer
test run. Skipping the real BitLocker smoke cannot authorise a release, and a
source or evidence change invalidates the receipt.

See the [test guide](docs/testing.md) for the four test layers and the manual
Windows checks. The [threat model](threat-model.md) covers per-PC protectors,
recovery and what remains exposed on an unencrypted host.

## Security limits

VaultDrop protects a locked VHDX and keeps the routine unlock secret out of the
user process. Recovery keys and BitLocker secrets travel to PowerShell through
stdin, never command-line arguments.

These limits still matter:

- **High, Windows drive without BitLocker or Device Encryption:** the VHDX
  remains encrypted, but an attacker with the whole PC can alter the LocalSystem
  broker or its configuration offline. On the original hardware, a replacement
  broker could use the machine protection key without the intended Hello gate.
  Enable BitLocker or Device Encryption on the Windows volume before treating
  VaultDrop as protection against determined whole-PC theft.
- **High on an unencrypted host, software-key fallback:** without a usable TPM,
  the non-exportable machine key lives in the Windows software key store. This
  is weaker than TPM-backed storage and becomes especially exposed when the
  Windows volume is readable offline. Use a working TPM and host BitLocker where
  possible. VaultDrop reports the stored provider rather than silently guessing
  from the current boot.
- **High on an unencrypted host, forced sleep or hibernate:** the broker blocks
  automatic sleep while the vault is open and makes a best-effort lock on a
  suspend notification. Windows can still honour a user-forced request before
  that lock is verified. Lock first, especially when the hibernation file is not
  protected by full-drive encryption.
- **Medium, unsigned free build:** the free build is not Authenticode signed.
  UAC can show an unknown publisher and SmartScreen may warn. A SHA-256 release
  hash can detect a changed download when obtained through a separate trusted
  route, but it cannot prove publisher identity or stop offline replacement.
- **Medium, deleted source files:** move mode performs ordinary deletion. SSD
  wear levelling, temporary files, thumbnails, the pagefile and backups can
  retain traces. VaultDrop makes no secure-delete claim. Put new secrets
  directly into the mounted vault where possible.
- **Backups:** an external SSD is supported, but it must not be the only copy.
  Back up or unplug the VHDX only while it is locked and detached, and keep the
  recovery key somewhere else.
- **Compromised Windows session:** VaultDrop is not a defence against malware,
  an administrator or kernel-level attacker controlling the PC while the vault
  is open.

## Licence

VaultDrop source is under the [MIT licence](LICENSE). Bundled fonts are under the SIL Open Font
License, with copies in the fonts folder. Binary releases include a
`ThirdPartyNotices.txt` sidecar with the applicable runtime, SDK and font
notices and licence texts. See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)
for the versioned inventory and provenance, and [`LICENSES/`](LICENSES/) for
the copied texts.

## Contributing and security reports

See [CONTRIBUTING.md](CONTRIBUTING.md) for the local build and test boundary,
and [SECURITY.md](SECURITY.md) for reporting a suspected vulnerability
privately.
