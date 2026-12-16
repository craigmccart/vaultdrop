# VaultDrop testing

Four automated layers, a self-tested release gate, and a short list of
things a person still has to do.

## Run everything

```
.\run-tests.ps1
```

Builds, runs the gate self-tests and all four layers, then prints one
summary. Expect a single admin
prompt for the BitLocker layer. Add `-SkipSmoke` to leave that one out
and stay fully unattended. Every run writes evidence and a receipt beneath
`TestResults\run-<run-id>`. Only a full run with all four layers passing can
authorise `build-release.ps1`.

Runs on Windows PowerShell 5.1, the shell that ships with Windows. You do
not need to install PowerShell 7.

## Gate self-tests

Before any layer runs, `run-tests.ps1` executes these self-tests and stops
the run if any fails:

```
tests\TestReceipt.SelfTest.ps1
tests\BuildReleaseGate.SelfTest.ps1
tests\ReleaseNotices.SelfTest.ps1
```

The first proves a receipt is only issued when all four layers pass and
the source bytes have not changed underneath the run. The second proves
`build-release.ps1` refuses to materialise anything without a valid
receipt. The third verifies that the release notices preserve every bundled
licence in a deterministic file without exposing the checkout path.

If the gate itself is broken then every result underneath it is
worthless, so these run first rather than being taken on trust.

## Layer 1: unit tests

```
dotnet test --solution VaultDrop.sln
```

The suite covers the broker security boundary, Hello signature verification,
one-use challenges, TPM and software-key provider selection, recovery delivery,
second-PC enrolment, path pinning, the engine, PowerShell script builders,
guarded recovery-key export, verified copying and the auto-lock lease. It also
checks cancellation of privileged process trees and the automatic-sleep
safeguard. Privileged disk operations are faked, so no VHDX is mounted and
nothing needs administrator rights.

Passing means the logic is sound in isolation. It says nothing about
whether BitLocker itself behaves, which is layer 4.

## Layer 2: UI cases

```
tests\VaultDrop.UiTests\bin\Debug\net10.0-windows\VaultDrop.UiTests.exe
```

Loads the real `MainWindow`, `WizardWindow` and recovery surfaces in-process,
with scripted broker and engine boundaries behind them, and walks 55 checks
across 54 numbered flows. No admin, no real vault, no physical mouse. Writes a UI log in the run evidence directory.

Two things make this work. Modal dialogs would deadlock an unattended
run, so watchers answer the Win32 message boxes and fill the legacy password
prompt used only by the engine harness. And `OnDrop`
delegates to a public `HandleDropAsync`, because a real OLE drag is the
one gesture no harness can synthesise.

What it covers:

| # | Case |
|---|------|
| 1 | Wizard runs end to end, durably writes the recovery key, then confirms delivery |
| 2 | Next stays disabled until a recovery-key location is chosen |
| 3 | Saving the key beside the vault warns |
| 4 | A cloud-synced vault path warns |
| 5 | Legacy engine harness only: wrong password rejected inline, right one unlocks |
| 6 | Dropped folder keeps its structure |
| 7 | Move mode with the original held open: copy kept, original kept, file named |
| 8 | Drop larger than free space refused, nothing written |
| 9 | Auto-lock fires after the idle window |
| 10a | Closing minimises to the tray |
| 10b | The tray path restores the existing window |
| 11 | Exit locks before quitting |
| 12 | Relaunch offers to lock a vault left open |
| 13 | The lock-on-sign-out path works, and the handler is wired |
| 14 | Existing-vault setup adds this PC without replacing other protectors |
| 15 | An invalid recovery key cannot replace the current Hello credential |
| 16 | A failed broker commit retains the original Hello credential |
| 17 | Restart falls back safely when a pending Hello key is missing |
| 18 | The Hello slot transition is durably committed before the old credential is retired, and contains no key material |
| 19 | Restart reconciles a stale prepared Hello transition after a marker-switch failure |
| 20 | An existing recovery destination blocks creation and is not overwritten |
| 21 | An unsaved one-time recovery key stays visible, and retry does not recreate the vault |
| 22 | Setup cannot close while creation owns the reserved recovery destination |
| 23 | An empty create response retries broker-held recovery delivery without recreating |
| 24 | A disconnected create response resumes delivery after the wizard restarts |
| 25 | Broker acknowledgement happens only after durable export and can be retried |
| 26 | TPM/software provider, host encryption and open-vault warnings reflect the reported state |
| 27 | A missing vault parent folder is created before privileged setup starts |
| 28 | Exit stays open when the broker cannot verify that the vault is closed |
| 29 | A lost existing-vault enrolment response retries without adding another protector |
| 30 | Lost local app configuration restarts without adding another protector |
| 31 | A saved recovery key repairs Hello after a pre-acknowledgement reset and restart |
| 32 | A committed recovery repair survives a lost broker response and another restart |
| 33 | An already-acknowledged vault requires proof of the existing recovery key and never claims a new file was saved |
| 34 | Setup cannot close after recovery proof until the broker verifies that the vault is locked |
| 35 | A lost recovery-proof response is resolved by a verified lock before setup allows retry or close |
| 36 | The recovery Save dialog never pre-creates its chosen file before VaultDrop can apply the final owner-only ACL |
| 37 | Controlled Folder Access blocks recovery export before Hello and points back to another NTFS/ReFS location without weakening ransomware protection |
| 38 | The elevated setup launch runs trusted Windows PowerShell from its verified staging directory, not a stale inherited one |
| 39 | A failed setup launch reports the real native Windows error instead of a generic failure |
| 40 | The elevated launcher re-verifies the pinned Setup binary immediately before executing it |
| 41 | The vault contents panel lists drops while unlocked, and no names linger after locking |
| 42 | The menu opens and file intake, settings and lock controls disable during an operation |
| 43 | The lock button follows the vault state: disabled Locked, Detach when mounted, Lock Now when open |
| 44 | A missing vault maps to a Check again path instead of a dead end |
| 45 | The elevation guard offers a de-elevated restart once and never loops |
| 46 | The host-warning snooze hides accepted warnings for 30 days and voids itself when the posture changes |
| 47 | A stopped broker service is offered a start, never answered with a fresh setup run |
| 48 | Setup waits for Windows Hello availability and ignores stale retry results |
| 49 | A failed settings save preserves the current values and leaves the dialog open for retry |
| 50 | Recovery locks the vault before the replacement Windows Hello prompt |
| 51 | A failed lock before the prompt leaves the original credential unchanged |
| 52 | The countdown survives a status refresh and an overdue lock takes priority over the heartbeat |
| 53 | Auto-lock still runs when the window is hidden in the tray |
| 54 | A failed auto-lock does not renew the broker lease |

## Layer 3: visual render

```
tests\VaultDrop.Preview\bin\Debug\net10.0-windows\VaultDrop.Preview.exe C:\tmp\VaultDropShots
```

Renders the main locked and unlocked states, recovery, new-vault wizard,
Windows Hello setup, second-PC setup, acknowledged-vault recovery proof and
settings. No admin, and it does not steal focus. Produces nine PNGs plus
`preview.log`.

For design review, append `--extra` after the output directory to render
expanded protection details, a long list of folders and a missing vault at
minimum window size. These three optional images go in the `extra` subfolder.

Check these three lines every time:

```
RENDERED product/display: family='Archivo' weight=Black embedded=True
RENDERED status/body: family='IBM Plex Sans' weight=SemiBold embedded=True
RENDERED detail/mono: family='IBM Plex Mono' weight=Normal embedded=True
```

They report what live controls **actually rendered with**, not what the
theme file claims. A missing control, wrong family or non-embedded font fails
the preview process. This check exists because the fonts once silently
fell back to Arial while `Tokens.xaml` looked perfectly correct. A
system font named here is a failure even though nothing crashed.

The contents shown in these screenshots are explicit demo fixtures. The UI
cases exercise actual metadata enumeration against disposable local files.
Preview setup uses a simulated Hello availability result and never requests
Windows Hello approval.

## Layer 4: real BitLocker

```
tests\VaultDrop.SmokeTest\bin\Debug\net10.0\VaultDrop.SmokeTest.exe --work-dir C:\tmp\VaultDropTest-20260830-141500000-A1B2C3D4
```

Creates a throwaway 500 MB vault under the run folder, runs the
disk lifecycle against real BitLocker, then destroys it. Roughly 45
seconds, needs admin, keeps a local log. Use a dedicated empty work root. The harness checks for orphaned test disks in sibling run folders, so never point it at a shared or personal directory. The combined runner defaults to TestResults under this checkout. Progress goes to
`smoke.log` as it runs, so you can watch from another window.

Order matters here. You cannot unlock before mounting, the
file-survival check only means something after a full lock cycle, and
stages 15 to 20 only prove anything in sequence: each per-PC key has to
be shown to work independently before the one it replaces is retired.

1. Sweep orphaned vaults from any crashed run
2. Create the vault, XTS-AES 256, return a recovery key
3. Status reads Locked straight after creation
4. Mount without assigning a drive letter
5. Status reads MountedLocked
6. Wrong password is rejected
7. The original password unlocks
8. A drive letter is assigned only now, after unlocking
9. A second unlock call on an open vault is harmless
10. Status reads Unlocked and reports free space
11. Copy a fake 2FA file in, verified by SHA-256
12. Record the baseline recovery protector
13. Lock and detach
14. Status reads Locked and the drive letter is gone
15. Recovery unlock adds two independent in-memory external keys
16. The first external key independently unlocks after a full lock
17. The second external key unlocks, and only the original password protector is retired
18. The first external key still unlocks, then its exact protector is retired
19. The retired key is rejected, and the remaining external key still unlocks
20. Recovery still unlocks after device protector retirement

Stage 4 is a regression guard, not a formality. See below.

Last line reads `RESULT: ALL PASS` or `RESULT: FAILED`, and a failure
names the stage and reason.

## Why a locked vault has no drive letter

Worth knowing before anyone "tidies up" the mount code.

Mount deliberately attaches the vault with `-NoDriveLetter` and returns
the volume path (`\\?\Volume{...}\`) to unlock against. The drive
letter is assigned afterwards, as a separate step, once the vault is
open.

The reason is that Windows watches for locked BitLocker volumes that have a
drive letter and raises its own unlock prompt. That prompt can steal focus from
VaultDrop's Windows Hello approval. The production service holds the random
BitLocker secret, so Windows must never display a competing password box.

Giving the letter out only after unlocking means Windows never sees a
locked lettered drive, so it never asks. Confirmed by watching every
window that opens during a full smoke run: nothing appears.

`Unlock` also treats an already-unlocked vault as success, so if the
vault does get opened by some other route, VaultDrop will not report an
error for work that actually succeeded.

To check this yourself, run `tests\watch-bitlocker-prompt.ps1` alongside
the smoke test. It logs every window that appears during the run, with
timestamps you can line up against `smoke.log`.

## Still needs a person

The automation drives the window code, not the operating system around
it. These are the gaps, and they are worth doing before a release.

| # | Check | Why automation cannot |
|---|-------|----------------------|
| 1 | Physically drag files onto the window from Explorer. Test **Choose files** and **Add files** with multiple disposable files, then cancel the picker and check nothing changes. | The harness calls `HandleDropAsync` directly. The OLE drop target registration and the drag-over highlight are untested by it. |
| 2 | Tray icon appears, and its menu items work when clicked | The harness drives the window and the lock path, not the notification area or the context menu. |
| 3 | Browse buttons in the wizard | The file dialogs are OS-owned. The harness sets the chosen path directly. |
| 4 | Balloon notification on auto-lock | Shell-owned, and invisible to an in-process test. |
| 5 | Genuinely lock, disconnect and sign out of Windows with the vault unlocked | Layer 2 case 13 proves the handler is wired and the call locks. It cannot make Windows raise the real session events. |
| 6 | Create and unlock a throwaway vault through genuine Windows Hello | Hello owns the secure prompt and needs the enrolled user present. This is the routine authentication step, not the recovery route. |
| 7 | Use the 48-digit key for both **Unlock only** and **Unlock + re-enrol Hello** | The harness proves transaction order and failure recovery, but only Windows and BitLocker can prove the real key and credential work together. |
| 8 | Approve the one-time broker installation and verify later launches stay non-admin | UAC and Windows Service Control are outside the in-process harness. The unsigned free build may also show unknown-publisher or SmartScreen warnings. |
| 9 | Reconnect an external SSD under a different drive letter | Needs removable hardware and a real Windows volume change. Lock and detach before unplugging it. |
| 10 | Add the locked vault to a second PC with its recovery key and that PC's Hello | Needs another supported PC. Confirm the first PC still opens the vault afterwards. |
| 11 | Save a throwaway recovery key to NTFS, then try FAT or exFAT | The exporter tests ACL and filesystem rules directly. The real file picker and removable-media behaviour still need a person. NTFS or ReFS must succeed; FAT and exFAT must be rejected. |
| 12 | Check the host-protection panel on an unencrypted Windows drive and on a protected one | The UI harness supplies both states. A real run must confirm the broker detects the actual Windows volume and stored TPM or software provider. |
| 13 | With a throwaway vault open, wait for automatic sleep, then separately request sleep or hibernate | Automatic sleep should be blocked. A user-forced request is only best-effort and may beat the lock, so this is a limitation check, not a promise that forced suspend is safe. |
| 14 | Read the Move warning and test only with disposable files on an SSD | Move is ordinary deletion after verified copy. There is no secure-delete guarantee because SSD wear levelling and Windows artefacts can retain data. |

Use a throwaway vault for all of these. Several deliberately provoke
failures.

## Auto-lock acceptance

Set auto-lock to one minute in Settings. Unlock the vault, move the pointer
away from VaultDrop, and leave it untouched for 75 seconds. It should lock
and its drive should disappear from Explorer. Repeat with the window
minimised, then with it closed to the tray. Restore the window and check it
says locked. Activity in VaultDrop restarts the timer; Explorer activity does
not. Transfers through VaultDrop defer auto-lock until the operation finishes.

## Recovery acceptance boundary

When testing **Unlock + re-enrol Hello**, leave the first Hello prompt open
for at least 45 seconds before approving it. Recovery must finish without a
broker connection error. Then lock the vault and unlock it with Hello alone.
The recovery workflow checks the key and locks the vault before showing the
replacement-credential prompt, so human input cannot exhaust an open-vault
heartbeat lease.

Windows Hello approval proves routine local access. It does not replace the
separate 48-digit disaster-recovery key, and VaultDrop does not add another
in-app MFA prompt. A release is not recovery-tested until a person has used the
key to recover Hello and has enrolled the same locked vault on another PC.

The recovery key must stay separate from the VHDX. The wizard's NTFS/ReFS export
is a plaintext file protected by a local Windows ACL, not an encrypted portable
backup. Another PC may need an administrator to take ownership. A password
manager or printed copy avoids that SID dependency.

If the desktop app's local configuration is lost after the broker has already
acknowledged recovery delivery, setup treats the broker's VHDX as authoritative.
It does not create or claim a second recovery file. The user must prove the
existing 48-digit key, and setup cannot close between that recovery unlock and a
broker-verified lock.

## Host and storage boundary

The VHDX can live on an internal or external SSD. Back it up, copy it or unplug
it only while it is locked and detached. Keep the recovery key on different
media.

VaultDrop works when the Windows volume is not encrypted, but that state fails
the strong whole-PC theft boundary. An offline attacker can replace the broker
on the system drive and then use the original hardware's machine key without
the intended Hello gate. This remains High severity until host BitLocker or
Device Encryption is enabled. Software-key fallback is weaker again because
the machine key is stored by the Windows software KSP rather than TPM hardware.

## Installer acceptance on an isolated Windows PC

Use a clean Windows 11 24H2 or newer x64 Pro VM with a checkpoint or a spare test PC. Keep production drives and folders disconnected. Use a separate account, a throwaway VHDX, dummy files and a recovery key generated in that environment. Never import real credentials. Use a second disposable PC for portability. Retain only pass/fail, build identity and sanitised errors.

| Check | Expected result |
| --- | --- |
| Clean machine without shared .NET | Verify SHA256SUMS. Run the installer as a standard user with UAC approval. One Start shortcut and Installed Apps entry appear. No service runs before first enrolment. Cancel at each prompt and retry. |
| First enrolment | Confirm a standard desktop token and LocalSystem broker. Verify the protected directories and quoted service path. Check Settings shows the expected build. Verify Hello, copy, recovery export and lock. |
| Before upgrade | On a separate checkpoint, use the previous source preview to create a test vault. Record file digests and protector types locally without recording key values. Check recovery and lock. |
| Upgrade | Reject an open app, attached vault and disconnected enrolled drive. After normal exit, install over the preview. Confirm unchanged owner, protector IDs, config, files and Hello access. Test automatic locking and a stopped broker. |
| Failure and rollback | In the VM only, hold the desktop executable open without delete sharing during update. Expect rollback. On separate checkpoints interrupt setup before and after service start. Retry the verified installer. Expect the previous build to be restored before retry, with no stale journal or working mixed versions. |
| Downgrade | Check an older managed build and a same-version different build are refused, even after removal. Confirm no files or service configuration changed. Never approve an untrusted installer. |
| Uninstall | Pending recovery delivery, an open vault and a cancelled confirmation must leave access intact. With the vault locked and recovery checked, remove through Installed Apps. Check service, shortcut, registration and program files are gone after a restart. Check the VHDX, recovery copy and device enrolment remain. |
| Reinstall | Use the same installer and account. Check Hello still works, the test files match, and there are no extra protectors. Repeat with a missing desktop config. Exercise recovery, re-enrolment and the second-PC sequence above. |
| Accessibility | Check Tab, Shift+Tab, Enter, Escape, Narrator, 125%, 150% and 200% scaling and a small work area. Enter in normal Recovery must only unlock. Pending repair must clearly require re-enrolment. Check the Settings version, warnings and lock button remain reachable. |

Revert the VM after each destructive case. A receipt covers the automated layers only. It cannot prove the installer, physical prompts or second PC worked.
