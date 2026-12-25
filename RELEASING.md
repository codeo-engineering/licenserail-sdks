# Releasing

`.github/workflows/release.yml` (Actions → Release → Run workflow) is started by hand: choose the package and the version.

- Without **publish** it runs all SDK tests and the end-to-end tests, builds the package and keeps it as an artifact. Nothing is published.
- With **publish** (from `main` only) it does the same and then publishes. A published version can't be replaced.

**npm packages** are under the npm organization of the developer, `codeo-engineering` (user decision 2026-12-10):
`@codeo-engineering/licenserail`, `@codeo-engineering/licenserail-embedded` and `@codeo-engineering/licenserail-youtrack`.

- Only 0.1.8 was published as `@codeo-solutions/...` (2026-12-04). It stays on npm, deprecated:
  `npm deprecate "@codeo-solutions/licenserail@*" "Moved to @codeo-engineering/licenserail"` (same for `-embedded` and
  `-youtrack`). The message on the `@codeo-engineering` packages is removed with `npm deprecate "<name>@*" ""`.
- The unscoped `licenserail`, `licenserail-embedded` and `licenserail-youtrack` 0.1.0 (2026-11-25, from a personal account) were
  a mistake and were unpublished on 2026-11-26. Hold those names with the placeholders in `tools/npm-placeholders` so nobody
  else can publish under them: `node tools/npm-placeholders/make.mjs`, then in each folder `npm publish` (signed in to npm as
  an owner of the names), then `npm deprecate "<name>@*" "Use @codeo-engineering/<name>"`. A placeholder only throws
  an error that names the scoped package.

All packages share one version. `node tools/check-versions.mjs 0.1.0` lists the places that differ; the workflow runs it too.

## Once, before the first release

Accounts are opened by a person on behalf of Codeo Solutions, with two-factor authentication. Put the secrets into the GitHub
environment `release` of this repository (Settings → Environments), with a required reviewer if the plan allows it.

| Package | Account / setup | Secret in `release` |
|---|---|---|
| npm `@codeo-engineering/licenserail`, `-embedded`, `-youtrack` | npmjs.com, organization `codeo-engineering`. Trusted publishing can only be set on a package that exists, so the first version of a new package is published once by hand (`npm publish --access public` from the built folder, signed in as a member of the org); then per package Settings → Trusted publishing → GitHub Actions: `codeo-engineering` / `licenserail-sdks`, workflow `release.yml`, environment `release`, **Allow npm publish** checked (set up 2026-12-01; a connection that hasn't published within 2 days expires and must be recreated). After the first trusted publish: Publishing access → "Require two-factor authentication and disallow tokens" and revoke the old token | none (`NPM_TOKEN` no longer used) |
| NuGet `LicenseRail` | nuget.org; owned by the organization `codeosolutions` (admins: cagataykalsan, İpek; added 2026-12-04) with an org-owned Trusted Publishing policy; after the first release through it, delete the old personal policy and remove `cagataykalsan` as a direct owner; the policy creator's user name in the repository variable `NUGET_USER` (a policy stops working when its creator leaves the org: another admin re-creates it and updates the variable); Trusted Publishing policy: owner `codeo-engineering`, repository `licenserail-sdks`, workflow `release.yml`, environment `release`, push new packages, `LicenseRail*` (a private repository keeps it temporary for 7 days until the first publish) | none |
| PyPI `licenserail` | pypi.org; pending trusted publisher: owner `codeo-engineering`, repository `licenserail-sdks`, workflow `release.yml`, environment `release` | none |
| crates.io `licenserail` | crates.io (GitHub sign-in, verified email). Owners: cgtyklsn09 and ipektekin (2026-12-04: no single-person dependency). Trusted publishing (`rust-lang/crates-io-auth-action`): crate Settings → Trusted Publishing → GitHub: `codeo-engineering` / `licenserail-sdks`, workflow `release.yml`, environment `release`; any owner can set it up and it belongs to the crate, not to a person. After the first trusted publish delete the old personal token and the secret | none (`CARGO_REGISTRY_TOKEN` no longer used) |
| Maven `com.licenserail:licenserail` | central.sonatype.com; namespace `com.licenserail` verified by a DNS TXT record; user token; GPG key, public part on a key server | `MAVEN_CENTRAL_USERNAME`, `MAVEN_CENTRAL_PASSWORD`, `MAVEN_GPG_PRIVATE_KEY`, `MAVEN_GPG_PASSPHRASE` |
| Swift | public repository `licenserail-swift`; deploy key with write access | `SWIFT_DEPLOY_KEY` |
| Packagist `licenserail/licenserail` | public repository `licenserail-php`; deploy key with write access; submitted on packagist.org on 2026-12-02. Maintainers: cagatay.kalsan and the shared company account `licenserail` (licenserail@gmail.com, added 2026-12-04). The workflow tells Packagist about each release with the `licenserail` account's safe API token (secrets updated 2026-12-04) | `PHP_DEPLOY_KEY`, `PACKAGIST_USERNAME`, `PACKAGIST_TOKEN` |
| Go, C++, CLI | this repository must be public | none |

npm publishing uses trusted publishing (OIDC) since 2026-12-01, ahead of npm's January 2027 end of token publishing.

The mirror repositories `licenserail-swift` and `licenserail-php` start empty; the workflow fills them.

The end-to-end tests read the API image: give this repository read access to the package `licenserail-api` (GitHub → package →
Package settings → Manage Actions access, role Read). Done on 2026-11-25.

A run takes about 25 minutes the first time for a commit; a second package from the same commit reuses that commit's earlier SDK test
and end-to-end results (job `reuse`) and takes a few minutes. After a failed publish step use "Re-run failed jobs": the tests are not repeated. A new npm package
shows `0.0.0-stage` for about a minute before its version appears. Start at most two releases at once: GitHub keeps one waiting
run and cancels an older waiting one.

## Order

1. Check that every package name is still free, and make this repository public.
2. Run every package once without publish and look at the artifacts.
3. Publish `npm-licenserail`, `npm-embedded`, `npm-youtrack`, `nuget`, `pypi`, `crates`.
4. `maven`: the workflow uploads and validates; press Publish on central.sonatype.com.
5. `go` (tag `go/v0.1.0`), `cpp` (tag `v0.1.0`), `swift`, `php`.
6. `cli`: the workflow makes a draft GitHub release; publishing the draft creates the tag `cli/vX.Y.Z` (0.1.6 published 2026-12-02, linked from the CLI docs page).
7. Install each package in an empty project with the command from the docs. For C++ and the CLI on Windows and macOS run
   the workflow "Install check" with the published version.

The CLI's program lives in `cli/cmd/licenserail`, so `go install .../licenserail-sdks/cli/cmd/licenserail@latest` installs a
program called `licenserail` (Go names it after the last folder).

## A new version

Every working day with changes is a new version (breaking change: major, new feature: minor, fix: patch). Add the day to
`CHANGELOG.md` with the packages that were published, then tag the day's last commit `vX.Y.Z`.


Change the version everywhere (the check lists the places; also `npm install --package-lock-only` in the three npm folders),
merge to `main`, then run the workflow per package. The end-to-end tests run against the published API image: when an SDK
needs a server change, release the API first. Integration code and docs that name the new version follow after the packages are out.
