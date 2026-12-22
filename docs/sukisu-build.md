# Build original SukiSU Nova

[Home](../README.md) · [Workflow](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/workflows/sukisu.yml) · [Pinned inputs](../config/sukisu.json)

The [original build and OTA rehearsal](sukisu-2026121600.md) passed for GrapheneOS `2026121600`. The [first hardware check](hardware-2026121600.md) found a Manager connection failure. The [argv profile](argv.md#hardware-result) includes the startup fix that passed the device test.

This variant integrates the original Nova driver into the tested GrapheneOS spacecraft kernel. It uses upstream commit `1439545f12bf`, the revision identified for Linux 6.18 by the author of [msg-GrapheneOS](https://github.com/mgiganto/msg-GrapheneOS/releases/tag/2026120600). The original Manager 3.0.0 is verified against both its release digest and the signing certificate expected by that driver.

The source archive is copied intact. Every upstream file and link is checked before and after the build. No SUSFS kernel patches are added. The KPM option stays off, as it does by default in the selected upstream revision. Other original driver components remain present.

## What integration changes

Three tracked files in the GrapheneOS common source tree change. The drivers Makefile and Kconfig gain the entries documented by Nova's setup script. The ARM64 Kleaf rule gains a configuration fragment and fixed Nova version metadata. The fragment selects the built-in driver. No driver implementation is edited.

Kbuild accepts the fixed version values as make command-line arguments. This avoids network queries for version numbering during the build. The displayed version is `v3.0.0-1439545f@main`, driver code 35001. The unmodified Manager APK has version code 35000. The source review establishes the signing identity, not runtime behavior of the Manager.

GrapheneOS' normal source stamping marks the integrated common kernel as dirty. The output records this rather than claiming the original kernel was rebuilt without integration. Modules must match the resulting kernel's version and structure layout.

## Run in two stages

1. For the historical comparison, run **SukiSU build** on `main` with `variant=original`, `mode=standard` and an empty `check_id`. The current default variant is [release](release.md).
2. Review the generated configuration, full source inventory and successful Kleaf analysis. The inspection generates Kconfig output, without compiling the complete kernel.
3. Run it again on the same commit, with that inspection's run ID. The inputs are checked again before compilation.
4. Require both the build and provenance jobs to pass. If a stage fails, review the first error before any new build.

The archive contains the kernel, matching signed drivers, the original driver and UAPI sources with their licenses, the integration diff and the public module certificate. The Manager's verified download link, checksum and certificate details are recorded in `manager.json`. Owner AVB and OTA keys are not build inputs. No workflow flashes or contacts a phone.

## Updates and signing

The existing clean baseline remains a separate control. A Nova archive cannot pass the clean baseline verifier or automatically enter the clean OTA workflow. Use the separate [Nova OTA validation](sukisu-ota.md) after a successful Nova build. Any firmware intended for an already locked phone must eventually use that phone's existing AVB and OTA trust anchors. Those keys remain local.

This work does not establish successful boot, root grants, Custota installation, snapshot merge or data retention on hardware.
