# Code signing policy

This policy covers the Windows file that ADInternals HardenCheck publishes on the
[Releases](https://github.com/adinternalshub/ADHardenCheck/releases) page: `ADHardenCheck.exe`.

## Status

| Proof | Status | How to check |
|---|---|---|
| SHA-256 hash in every release | **Active** | `Get-FileHash .\ADHardenCheck.exe -Algorithm SHA256` |
| Build attestation, signed by GitHub through Sigstore | **Active** | `gh attestation verify .\ADHardenCheck.exe --repo adinternalshub/ADHardenCheck` |
| Code-signing certificate (Authenticode) | **Not yet** | File properties > Digital Signatures |

The attestation proves which workflow, commit and repository built the file. It is not a code-signing certificate: Windows does not show
it, and SmartScreen may still warn at the first start.

The release workflow is prepared for the [SignPath Foundation](https://signpath.org/) open-source program. When the project is accepted,
releases will be signed and carry this line:

> Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org).

Until then, treat a file that claims to be signed by this project as suspicious.

## How a release is built

- Every release file is built by GitHub Actions ([`build.yml`](.github/workflows/build.yml)) from a tag in this public repository, with the
  .NET Framework compiler that ships with Windows. Release files are never built or signed on a personal computer.
- The maintainer publishes exactly those files with [`publish-release.ps1`](packaging/publish-release.ps1), which checks their hash and
  build attestation first.
- All automated checks must pass before anything is published.
- Only files built from this repository's source are released. No third-party or Microsoft binaries are included.

## Team roles

| Role | Who |
|---|---|
| Committers and reviewers | [Jinish Kunjilikkattil (@adinternalshub)](https://github.com/adinternalshub) |
| Approvers of signing requests | [Jinish Kunjilikkattil (@adinternalshub)](https://github.com/adinternalshub) |

## Privacy

The app sends nothing to the author or to third parties. See [PRIVACY.md](PRIVACY.md).

## Contact

Report a problem with a release file to support@adinternalshub.com, or see [SECURITY.md](SECURITY.md).
