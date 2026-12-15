## zcash_script

[![Latest Version][version-badge]][version-url]
[![Rust Documentation][docs-badge]][docs-url]

[version-badge]: https://img.shields.io/crates/v/zcash_script.svg
[version-url]: https://crates.io/crates/zcash_script
[docs-badge]: https://img.shields.io/badge/docs-latest-blue.svg
[docs-url]: https://docs.rs/zcash_script

Rust implementation of the Zcash Script language.

### Publishing New Releases

Releases of the current line (`0.7.x`) are cut from `master`. A fix that must also reach an older
line is released there as a backport, from a branch based on that line's last release tag. Earlier
backports were published this way for `0.4.x` while `0.5.x` was current; `0.6.0` then took in the
changes from `0.4.4` and `0.4.5`.

Tags are named `zcash_script-vX.Y.Z`.

#### Release from `master`

1. Decide the release level (`patch`, `minor`, or `major`).
2. Bump the version and apply changelog/doc replacements:
   ```bash
   cargo release version --verbose --execute --allow-branch '*' -p zcash_script patch # [ major | minor ]
   cargo release replace --verbose --execute --allow-branch '*' -p zcash_script
   ```
3. Update `CHANGELOG.md`.
4. Open a PR with the changes, get it reviewed, and wait for CI to pass.
5. Create a [new GitHub release](https://github.com/ZcashFoundation/zcash_script/releases/new) for the tag.
6. Publish the crate:
   ```bash
   cargo release publish --verbose --execute -p zcash_script
   ```

#### Backport release to an older line

The commands use `X.Y.Z` for the older line's last release and `X.Y.W` for the backport.

1. Create a base branch from the older line's last release tag:
   ```bash
   git checkout -b backport/zcash_script-X.Y.W-base zcash_script-vX.Y.Z
   git push origin backport/zcash_script-X.Y.W-base
   ```
2. Create a working branch from the base branch:
   ```bash
   git checkout -b backport/zcash_script-X.Y.W
   ```
3. Cherry-pick the relevant commits from `master` (excluding release/merge commits).
4. Bump the version and apply replacements on the backport branch:
   ```bash
   cargo release version --verbose --execute --allow-branch '*' -p zcash_script patch
   cargo release replace --verbose --execute --allow-branch '*' -p zcash_script
   ```
5. Update `CHANGELOG.md`.
6. Open a PR from `backport/zcash_script-X.Y.W` targeting `backport/zcash_script-X.Y.W-base`, get it reviewed, and wait for CI to pass.
7. Create a [new GitHub release](https://github.com/ZcashFoundation/zcash_script/releases/new) for the tag.
8. Publish the crate from the backport tag:
   ```bash
   cargo release publish --verbose --execute -p zcash_script
   ```
