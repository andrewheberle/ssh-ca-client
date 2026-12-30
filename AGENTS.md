# AGENTS.md

## Project overview
This provides the client-side service to interact with the [Serverless
Certificate Authority](https://github.com/andrewheberle/serverless-ssh-ca).

## Repository layout
- `cmd/` - entrypoints for commands; should only include minimal code then call Execute of the relevant package
- `deb/` - Debian package specific files
- `docs/` - documentation of commands; the `ssh-ca-client-cli*.md` files are generated from the command definitions, `ssh-ca-client.md` is maintained by hand
- `internal/pkg/` - application packages; not importable by other modules
- `internal/e2e/` - end-to-end tests against the published server package; `testdata/ca/` pins the CA and its test server (`@andrewheberle/serverless-ssh-ca-testing`), which runs the CA under Node.js or workerd. Changes to how the CA is run belong in the server repo's `packages/testing`
- `internal/pkg/api/` - generated OpenAPI primitives to interact with the server implementation. Do not edit `api.gen.go` or `openapi.json`; `openapi.json` is copied from the CA package pinned in `internal/e2e/testdata/ca/package.json` and CI checks it matches, so update both with `npm run sync-schema --prefix internal/e2e/testdata/ca`.
- `internal/pkg/cli/` - primary package used by the CLI
- `internal/pkg/gui/` - primary package used by the GUI
- There is no `pkg/`: all packages live under `internal/`, so the module has no importable Go API. A public package becomes part of the semver promise, so add one only when the maintainer explicitly asks
- `policy/` - Group Policy Object's for Windows to manage GUI on Windows; included in MSI build
- `snap/` - Snap specific scripts and files
- `systemd/` - Systemd units for host key renewals and the user KRL; included in APT package
- `systemd-user/` - Systemd user units for the host KRL; included in APT package
- `templates/` - WiX sources and scripts for the MSI build, and `sign.sh`, which Authenticode-signs the Windows exes as GoReleaser builds them and the MSI in releases; built on Linux with `wixl` from msitools (0.106 or later), not the WiX Toolset, so only the WiX v3 subset that `wixl` supports can be used

## Build, test, lint
Run these before considering any change complete:
- Build: `go build ./...`
- Test: `go test -race ./...`
- End-to-end test (needs Node.js 24+ and npm): `go test -tags e2e -race ./internal/e2e/...`; set `E2E_CA_RUNTIME=workerd` to run the CA under workerd instead of Node.js, and run both when changing the harness
- Sync API schema after changing the pinned CA version (needs Node.js and npm): `npm ci --prefix internal/e2e/testdata/ca && npm run sync-schema --prefix internal/e2e/testdata/ca`
- Vet: `go vet ./...`
- Lint: `golangci-lint run` or `actionlint` for workflow changes m
- Format: `gofmt -s -w .` (or `goimports`); never commit unformatted code

## Code conventions
- Go version: [1.26], per `go.mod`. Don't bump it unless asked.
- Go toolchain: the `toolchain` line in `go.mod` pins the Go used by CI and releases (see `docs/adr/0001`). Renovate updates it; don't change it by hand unless asked. Moving the `go` line changes `GODEBUG` defaults, so it only moves when asked, after reviewing that Go version's `GODEBUG` changes.
- Logging: use `log/slog` with structured key/value attributes. No `fmt.Println` or `log.Printf` in service code.
- Errors: wrap with `fmt.Errorf("doing x: %w", err)`. Return errors rather than logging and continuing, unless at the top level or the parent contains a `*slog.Logger`.
- Context: pass `context.Context` as the first parameter for anything doing I/O; respect cancellation.
- Concurrency: guard shared state with `sync.RWMutex` (or channels). Run tests with `-race`.
- Interfaces: define them where they're consumed, keep them small. Decorators (caching, metrics) wrap the interface rather than modifying the implementation.
- Dependencies: prefer the standard library. Ask before adding a new module dependency. Run `go mod tidy` after any dependency change.

## Documentation
- Command line flag or behaviour changes must be reflected in `docs/` and `README.md`
- The CLI docs (`docs/ssh-ca-client-cli*.md`) are generated with `go generate ./internal/pkg/cli/` from the flags and the long descriptions and examples in `internal/pkg/cli/help.go`; edit those rather than the markdown. A test fails if the committed docs are out of date

## Testing
- Table-driven tests with `t.Run` subtests.
- Use fakes implementing the package interfaces; no network or external services in unit tests.
- New behaviour needs a test; bug fixes need a test that fails without the fix.

## Releases
- Releases are prepared by release-please (`release-please-config.json`, `.release-please-manifest.json`), which keeps a `chore(release): vX.Y.Z` PR open with the version bump and `CHANGELOG.md` entry, derived from conventional commit messages on `main`.
- Merging the release PR creates the `vX.Y.Z` tag and a draft GitHub release; the tag triggers the Release workflow, where GoReleaser adds the artifacts to the draft, the MSI is added and `checksums.txt` is updated to include it and signed again, and then the release is published. Only then do the `snap` and `apt` jobs publish the packages to the Snap Store and the apt repository. Releases are immutable, so all assets must be added before publishing.
- If a Release workflow run fails, re-run its failed jobs. The release is only published by the last step of the `publish` job, so until then it is still a draft and a re-run finishes it. Once it is published, only the `snap` and `apt` jobs can be left to re-run, each by itself, within the week that the run's artifacts are kept. Re-running all jobs then fails at GoReleaser, which can't add artifacts to an immutable release, before any package is uploaded again. A re-run uses the workflow and scripts at the tag, so a mistake in those needs a new patch version. A release that was published with something missing can't be fixed; release a new patch version instead.
- Don't edit `CHANGELOG.md` or `.release-please-manifest.json` by hand; release-please maintains them.
- PRs are squash merged with the PR title as the commit message, so PR titles must be conventional commits (`feat:`, `fix(scope):`, `feat!:` for breaking changes); the PR title check enforces this. Only `feat`, `fix`, `perf`, `revert` and breaking changes trigger a release.
- The commit has no body: the PR description does not reach it. Write the description as plain prose explaining what changed and why. A `!` in the PR title marks a change as breaking. A PR that also needs a footer, such as a `BREAKING CHANGE:` note for the changelog or `Release-As:`, ends its description with a block that release-please reads from the merged PR. The block holds the full conventional commit message, and the footer must be its last paragraph, with nothing after it:

  ```
  BEGIN_COMMIT_OVERRIDE
  feat!: remove the old config file format

  What changed and why.

  BREAKING CHANGE: what users must do.
  END_COMMIT_OVERRIDE
  ```
- Never delete, move, or force-push an existing tag. The Go module proxy caches versions immutably, so a retagged version won't be picked up. Fix forward with a new patch version.
- Don't edit `.goreleaser.yaml` or CI config unless the task is specifically about them.
- The Release workflow only builds a tag on a release PR's commit, one on `main` that changes only `CHANGELOG.md` and `.release-please-manifest.json`. If release-please is set up to change another file, add it to `.github/scripts/check-release-commit.sh`.
- `deb/apt-key.asc` is the public key of the apt repository, and publishing fails if the signing key is a different one. The README's install commands download it from `main`, so don't move or rename it. Users have this key installed, so changing it breaks `apt update` for them until they install the new one.
- `.github/scripts` and `deb/publish-apt.sh` are run by the Release workflow and tested by `build.yml`: `python3 -m unittest discover -v .github/scripts`, and `deb/test-apt.sh`, which needs Docker.
- Do not create or push a tag unless specifically directed to as this triggers the release workflow.

## Boundaries
- Don't commit secrets, tokens, or real config values.
- Don't modify generated files; regenerate them with `go generate ./...`.
- Keep changes scoped to the task. No drive-by refactors or renames.
- Changing how or where state is stored (keyring entries, the token store, state and cache files) needs a migration step in the client, so every 1.x release keeps working with what 0.27.x and earlier 1.x releases stored, and no one has to log in again or re-issue certificates.

## Agent skills

### Issue tracker

Issues are tracked in GitHub Issues for andrewheberle/ssh-ca-client, using the `gh` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

Uses the default labels: `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: one `GLOSSARY.md` and `docs/adr/` at the repo root. See `docs/agents/domain.md`.
