# Contributing

Thanks for taking an interest in VaultDrop. Please open a pull request with one focused change.

## Before opening a pull request

- Use the .NET SDK version pinned in `global.json` on Windows.
- Restore in locked mode and run `dotnet build VaultDrop.sln` and
  `dotnet test --solution VaultDrop.sln`.
- Run `tests\TestReceipt.SelfTest.ps1`, `tests\BuildReleaseGate.SelfTest.ps1`
  and `tests\ReleaseNotices.SelfTest.ps1` in Windows PowerShell.
- Explain user-visible and security-relevant changes, and include the checks
  you ran. Do not include vaults, recovery keys, credentials, personal test
  data or build output.

GitHub Actions checks the locked Release restore, solution build, unit tests
and release-gate self-tests on Windows. It cannot verify Windows Hello prompts,
real drag-and-drop, UAC, BitLocker behaviour or a second-PC recovery flow. See
[`docs/testing.md`](docs/testing.md) before describing those paths as tested.

## Scope and licensing

Keep changes within the documented Windows and BitLocker scope. Avoid claims
of secure deletion, protection from a compromised Windows session, or a
completed security audit. By submitting a contribution, you agree that it may
be distributed under the repository's MIT licence. Retain applicable third
party notices and identify new bundled assets and their licences in the pull
request.

## Maintaining the public repository

Branch from the current public main in a dedicated checkout. Keep the development repository separate. Never add the private history as a remote, merge it or copy its tree wholesale. Bring across reviewed source changes only. Check the staged patch, new paths, generated files and licence updates before a commit. Exclude fixtures containing personal information, test receipts, private keys, local paths, disks and build output.

Use a draft pull request for review and require passing Windows CI. Increase the four-part FileVersion for every distributed build. Keep the release version and release notes aligned. Run the full test gate on a clean checkout of the exact release revision. See [release readiness](docs/release-readiness.md) for the remaining acceptance checks.
