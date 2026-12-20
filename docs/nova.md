# SukiSU Nova source review

[Home](../README.md) · [Run the review](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/workflows/nova.yml) · [Reviewed inputs](../config/nova.json)

**Review Nova** reads a small set of versioned text files and the kernel configuration from the signed GrapheneOS release. No Nova build scripts run. The review does not modify the kernel, build a driver or grant access to a device.

## What to look for

A completed run means the metadata was inspected successfully. It does not claim that a particular version builds or boots on Pixel 11 Pro XL.

| Revision | Why compare it |
| --- | --- |
| [v3.0.0](https://github.com/SukiSU-Nova/SukiSU-Nova/releases/tag/v3.0.0) | First published Nova release after the Ultra name change |
| [1439545](https://github.com/SukiSU-Nova/SukiSU-Nova/commit/1439545f12bffe0263690ba862139b70ee5f20cf) | The author of [msg-GrapheneOS](https://github.com/mgiganto/msg-GrapheneOS/releases/tag/2026120600) identified it for the 6.18 build on earlier Pixels |
| [4d2be92](https://github.com/SukiSU-Nova/SukiSU-Nova/commit/4d2be92086794b33afad813e7e032dab99a97623) | December 19 main snapshot, with updated defaults |
| [builtin](https://github.com/SukiSU-Nova/SukiSU-Nova/tree/4bec532dd447e2852aa8932afa768255350c103a) and [builtin-new](https://github.com/SukiSU-Nova/SukiSU-Nova/tree/5a3ec4145059ed2c4f22c70a16a28a616e104c33) | Two separate trees with different configuration options |

The report distinguishes declared defaults from effective settings. An option shown as **not declared** says only that the inspected Kconfig lacks that switch. It does not prove that related code is absent. Reference counts flag names in the build files, including conditional entries. They do not measure runtime activity.

## Why the clean kernel stays separate

The Pixel kernel enforces module signatures and uses randomized structure layouts. Matching the Linux series alone does not establish driver compatibility. The stock kernel does not automatically trust a third-party module when an OTA is re-signed. Read the [Linux documentation](https://docs.kernel.org/admin-guide/module-signing.html) and the [GrapheneOS maintainer response](https://discuss.grapheneos.org/d/21355/15).

A community build on a different Pixel is useful evidence for a review. It does not establish compatibility with `spacecraft`, a working upgrade through Custota or safe migration of existing data.

## Updating the review

Use a separate commit to review any new revision and the SHA-256 digest of each text input in `config/nova.json`. The review refuses moving branches, unrecognized file sets and content changes. It never writes to the source lock, the repository or a release. The baseline workflow has no dependency on Nova.
