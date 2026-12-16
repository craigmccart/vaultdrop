# Windows release readiness

## 16 December 2026 | 1.0.0-beta.1 candidate

**Hold distribution.** Use a private test build first. The public project is a source preview. No stable release is recommended.

### Changes under review

- All nine projects target .NET 10. The pinned SDK is 10.0.405 with 10.0.16 runtime packs. The targeting package marks window-owned Hello operations as requiring build 26100. Limit acceptance to Windows 11 24H2 or later, x64, with BitLocker management.
- The installer design bundles desktop, setup, broker and licences. The build checks all embedded copies and file versions. Setup registers Installed Apps and a Start menu shortcut. Initial enrolment creates the service. No background updater runs.
- The desktop checks the authenticated service build. The installer uses protected rollback copies and a persistent version floor. Removal keeps device credentials, recovery data, settings and vaults. See the [security boundaries](../threat-model.md) and [user guide](Release-notes.md).

### Evidence

- Locked Release restore, compilation without warnings and 306 core tests passed locally. NuGet reported no known vulnerabilities or deprecations in the direct or transitive graph. Check the pull request for hosted Windows CI on the current revision.
- Tests cover the build handshake, downgrade and substitution policy, missing and attached disks, pending recovery, interrupted upgrades at file boundaries, rollback retry and corrupt backups using simulated data.
- A separate compile with inert text fixtures verified the outer installer resource names and hashes for the desktop, uninstaller and notices. This does not verify the final release executable.
- The first full run passed 55 simulated UI cases, nine renders, embedded font checks and the 20-step disposable BitLocker lifecycle plus cleanup. Packaging correctly rejected a reference XML sidecar. The project now excludes reference documentation at publish time and requires a fresh full run. The updated Settings, Recovery and compact layouts were inspected with demo data.

### Before distribution

1. Require a fresh passing receipt and clean build of the final revision. Rerun after source or evidence changes. Keep test logs, VM images and receipts private.
2. Complete the [isolated installation matrix and manual checks](testing.md), including actual service permissions and reboot cleanup, upgrade from the previous build, reinstallation, TPM and software storage, Hello on both PCs and recovery. Previous personal tests covered the old build.
3. Keep enrolled-device identification and lost-device revocation open before a public multi-PC beta. Review the net9.0 package layout in the [licence inventory](../THIRD-PARTY-NOTICES.md) before shipping.
4. Check Windows CI on the exact public revision. Create a draft prerelease for that commit, attach only the five gated files, download to an empty directory and compare every SHA-256 with the local originals. Obtain explicit approval before publishing.

### Signing and provenance

[SignPath Foundation](https://signpath.org/terms) offers free signing to approved open-source projects with vetting, build controls and restrictions on security tools. Eligibility is unconfirmed. No signing or purchase has taken place. Sign inner files before binding their hashes, sign the outer installer last and generate checksums afterwards.

[GitHub artifact attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations) support public repositories on GitHub Free. Only attest builds from a trusted workflow enforcing the full gate. Keep privileged runners away from pull requests. Never attest an arbitrary uploaded file as CI-built. Verify any future attestation using the GitHub CLI against craigmccart/vaultdrop. This does not establish an Authenticode publisher for UAC.
