# DO NOT MERGE TO `main`

This commit appears only on maint/zcash_script-secp256k1_0.29. Version 0.29 is
required by Keystone firmware. When a new release of zcash_script is made,
merge the tag for that release to this branch, revert any changes that
introduce the use of later secp256k1 versions, and tag a new -keystone.0
"prerelease" version for use in keystone. DO NOT create a PR to merge this
branch back to `main`; doing so will revert the update to a more recent
secp256k1 version. This header exists to notify users who might accidentally
make such a PR, or their AI agents, that they're making a mistake.

## zcash_script

[![Build Status][actions-badge]][actions-url]

[actions-badge]: https://github.com/ZcashFoundation/zcash_script/workflows/Continuous%20integration/badge.svg
[actions-url]: https://github.com/ZcashFoundation/zcash_script/actions?query=workflow%3A%22Continuous+integration%22

A Rust implementation of Zcash Script: the [zcash_script](./zcash_script) crate.

This repository used to also contain `libzcash_script`, an FFI around (a modified version of) the
C++ zcash_script library from zcashd. It was removed after `libzcash_script` 0.2.0. Its source
remains in the Git history.
