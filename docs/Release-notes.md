# VaultDrop 1.0.0-beta.1 for Windows x64

For testing with disposable files only. VaultDrop stores files on a BitLocker-encrypted virtual disk. The app, installer and local unlock service include .NET 10. You do not need to install a separate runtime.

## Before you start

Use a supported Windows 11 Pro, Enterprise or Education PC, version 24H2 or later, with BitLocker management and Windows Hello set up. Enable the TPM and encrypt the Windows drive. Avoid this beta on a PC you rely on. VaultDrop supports one enrolled Windows account and vault per PC.

## Check the download

Get the installer, SHA256SUMS and ThirdPartyNotices.txt from the same official release. In PowerShell, in the download folder, run

    Get-FileHash .\VaultDrop-1.0.0-beta.1-win-x64.exe -Algorithm SHA256

Compare all 64 characters with the installer entry in SHA256SUMS. Stop if they differ. Compare with an independently obtained trusted digest when possible. A matching hash alone cannot prove who supplied the download. The build is unsigned. If Windows shows Unknown publisher, or SmartScreen blocks the installer, pause and check the source. Do not turn off Windows protections.

## Install and unlock

1. Open the installer. Approve the expected Windows prompt and confirm installation.
2. Open VaultDrop from Start under your usual account. Choose a new throwaway vault or open an existing test vault.
3. Windows asks for permission to set up the unlock service on first enrolment. Approve Hello only for actions you started.
4. Keep the separate 48-digit recovery key away from the vault. Confirm you can read it before relying on Hello. The exported text file is plaintext. Keep a locked and detached backup of the VHDX.

## Upgrade or repair

Connect the drive. Lock the vault, exit VaultDrop from the notification area and close any old preview. Make a backup of the detached VHDX and check the recovery key first. Run the new installer once. It updates the desktop and broker together. No background updater checks for releases.

If interrupted, leave the files in place and rerun the same verified installer. Setup attempts to restore the previous program files before retrying. If it still fails, stop. Do not delete ProgramData, reset Hello or create a new vault over the old file. Keep your installer and use the recovery route below. Older portable shortcuts are not maintained. Open VaultDrop from Start.

## Recover

In Recovery, use **Unlock only** for one session. Choose **Unlock and re-enrol Hello** explicitly to replace the local credential. On a different supported PC, use **Open an existing vault** with a locked copy and its recovery key. The original PC retains access. Keep both copies protected.

Without VaultDrop, attach a backup copy of the VHDX using Windows Disk Management. Use the BitLocker recovery option with the 48-digit key, copy your files out, then lock and detach. Do not initialise or format a disk if Windows prompts you. No service can retrieve a lost key for you.

## Remove or reinstall

Finish saving the recovery key, keep the installer, connect the vault, lock it and exit the app. In Windows Settings, open **Apps > Installed apps > VaultDrop > Uninstall**. Read the confirmation and restart to finish cleanup. Uninstall removes the app, Start shortcut and service. It keeps your VHDX, recovery files, account settings, local enrolment, protected broker data and the version record. Reinstall the same or a newer release on the same PC and use the same Windows account. Use Recovery if Hello is no longer available.

## Limits

Removal does not revoke a device. There is no remote wipe or enrolled-device list. Losing an enrolled PC can expose copies of the vault. Rotate the secrets it contained and move to a fresh vault on a trusted device. Changes to one copy cannot protect an older copy. Lock before sleeping, moving or disconnecting the disk. Move mode uses ordinary deletion. This project has not had an independent security audit.
