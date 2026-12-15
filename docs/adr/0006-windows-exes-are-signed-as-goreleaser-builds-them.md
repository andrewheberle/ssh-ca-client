# Windows exes are signed as GoReleaser builds them

Releases Authenticode-sign the Windows exes so SmartScreen and Windows Installer show a known publisher. The exes used to be signed on a Windows runner after GoReleaser had built, archived, checksummed and uploaded them. So the release zips held unsigned exes, while the MSI held signed copies, and `checksums.txt`, its cosign bundle and the build attestation covered the unsigned ones.

So `templates/sign.sh` signs each Windows exe from a GoReleaser post-build hook on the `cli` and `gui` builds, before anything is archived or checksummed. The zip and the MSI then hold the same signed exe, and the checksums, SBOMs and attestation cover what users run. It uses jsign with Azure Artifact Signing, on Linux, with the same account and certificate profile as flarefs, so both projects build one publisher's SmartScreen reputation. jsign signs the MSI too, so a release needs no Windows runner.

`sign.sh` signs only when `SSH_CA_CLIENT_SIGN` is `1`, which only the Release workflow sets, so snapshots in CI and local builds stay unsigned. With it set, a missing setting fails the build, so a release can't go out unsigned. Only jobs in the `release` environment, which deploys from `v*` tags alone, can reach the signing identity, through a federated credential for that environment.

## Considered Options

- **Signing the exes after GoReleaser, on Windows**, with `azure/artifact-signing-action`: what releases did before. Only the MSI got the signed exes, and it needed two extra Windows jobs.
- **Running GoReleaser on Windows, or splitting the build across machines**: taking prebuilt binaries or splitting a run needs GoReleaser Pro, and running it all on Windows would move the deb, snap and SBOM steps onto a platform they're less proven on.
- **Signing pull request and snapshot builds**: it would let code from a pull request run with the signing identity.

## Consequences

The `goreleaser` job runs in the `release` environment, so it waits on any protection rules the environment has. jsign is a new release tool, pinned in `release.yml` by version and SHA-256 and updated by hand, as Renovate doesn't track it. The MSI built in CI from a snapshot holds unsigned exes and isn't signed itself, so it's only for testing. Artifact Signing's certificates last three days, so every signature is timestamped to stay valid after that.
