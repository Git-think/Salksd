# unbound_m FreeBSD build

This branch builds `dolonet/mtg-multi` for FreeBSD amd64. It does not install or restart a server. The deployment integration is a separate step.

## Branches and downloads

- `main`: `.github/workflows/update-unbound-m.yml` checks for upstream updates daily at 04:23 UTC (12:23 China Standard Time), and exposes a manual Actions run.
- `unbound_m`: build workflow, validation scripts and upstream selection, plus the generated `unbound_m.tar.gz`, `SHA256SUMS`, `info.json` and `build.json`. The last file is the manifest of the last successful build. Old commits remain available for rollback. No GitHub Release is created.
- `unbound`: continues to contain the two existing obfuscated deployment scripts. This build workflow does not write that branch.

Stable manifest address:

```text
https://raw.githubusercontent.com/Git-think/Salksd/unbound_m/build.json
```

Read the manifest first, then use the archive URL in its `assets` entry. Those URLs contain an immutable artifact commit, so the archive and checksums stay consistent even while a newer build is published. Verify the archive's SHA-256 against the value in the HTTPS manifest before extracting it. Do not mix branch-tip download files fetched at different times.

The package contains `unbound_m`, both required license notices and `info.json`. The archive, branch and server executable share the `unbound_m` name. A future deployment step can execute it without renaming it, then remove it after confirmed startup. This workflow itself does not download anything to Serv00 or alter its existing binary names.

## Upstream selection and publication

The reviewed starting point is upstream stable release `v1.15.0`, commit `cd177fda4cff0b2b9619d1e27194d0069d8321a7`. The daily job queries upstream's latest stable release. It never tracks development-branch pushes, drafts or prereleases. It rejects a moved baseline tag, a moved already-published tag, and automatic version downgrades.

If the upstream commit and build recipe already match a healthy publication, the job exits after checking metadata. Otherwise it checks out the exact upstream commit, verifies Go modules, runs upstream tests with the race detector, cross-compiles with `CGO_ENABLED=0`, and tests the executable inside a FreeBSD 14.3 VM. Go is selected using upstream `go.mod`.

Only after the build and tests pass does a separate publish job upload Git blobs and add two commits to `unbound_m`: the first updates the three artifact files; the second updates `build.json` with URLs pinned to that first commit. Existing source files are preserved in both commits. The update is non-forced. A concurrent edit to the recipe branch stops publication and requires a new run. A failure before manifest publication leaves consumers on the previous immutable build. A first-build failure leaves no usable manifest.

The source/build job has read-only repository access and does not retain checkout credentials. Only the publish job receives write access; it validates the package without executing its binary. Third-party actions are pinned to commits. Artifacts transferred between jobs are retained for seven days; the published Git branch is persistent. Binary Git history grows with successful versions and is not automatically rewritten or cleaned.

Human commits and pushes use the repository owner's `Git-think` identity. Generated build commits use the Actions identity. No personal access token needs to be stored in repository secrets for this workflow.

## Verification and limits

Local update tests cover moved tags, downgrades, unexpected tags, corrupt checksums, unsafe archive paths, incorrect binary architecture/OS and missing test evidence.

The isolated FreeBSD smoke test checks:

1. Native version execution, two-secret configuration and loopback listening.
2. Deleting the running executable, then removing a user via SIGHUP reload.
3. Invalid configuration reload preserves the active state.
4. Removing a temporary configuration only after reload acknowledgement.
5. Graceful stop, restarting from the same secret state, and removing the newly supplied executable.

It uses only temporary generated secrets and a temporary loopback stats endpoint inside the CI VM. The stats endpoint is not a proposed public production API. It does not connect to Telegram or test live user traffic. Upstream's own tests cover session revocation; native VM startup does not by itself prove Telegram connectivity or compatibility with a particular Serv00 account's limits.

Actions checks for new versions automatically; it does not upgrade running servers automatically. Server installation, expiry integration, process admission and binary deletion must be tested separately before deployment.

For manual checks, open **Actions → Check unbound_m upstream updates → Run workflow** on `main`. Leave `force` disabled for the usual check; enable it to rerun validation for the current version. GitHub's scheduled Actions run from the default branch, so the small dispatcher must remain in `main`. Public repositories may have scheduled workflows disabled after 60 days without repository activity; check the Actions status if updates stop.

To stop future automatic builds, disable the update workflow in GitHub Actions. Existing downloads remain available. Roll back a consumer by selecting a known successful `build.json` from Git history and using its immutable artifact URLs; restarting a deployed proxy is not performed by this repository workflow.
