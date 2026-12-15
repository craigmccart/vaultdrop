# Contributing

Thanks for taking an interest in VaultDrop. Please open a pull request with one focused change.

## Before opening a pull request

- Use the .NET SDK version pinned in `global.json` on Windows.
- Restore in locked mode and run `dotnet build VaultDrop.sln` and
  `dotnet test VaultDrop.sln`.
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
