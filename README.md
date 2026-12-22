# SukiSU-GrapheneOS

**Build and verify the Pixel 11 Pro XL kernel.** Start with the unmodified GrapheneOS sources. Compare the result with the kernel and drivers shipped for the phone.

[![Preflight](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/workflows/preflight.yml/badge.svg?branch=main)](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/workflows/preflight.yml)
[![Build baseline](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/workflows/baseline.yml/badge.svg?branch=main)](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/workflows/baseline.yml)
[![Check for updates](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/workflows/updates.yml/badge.svg?branch=main)](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/workflows/updates.yml)

[Hardware status](docs/argv.md#hardware-result) · [Owner OTA](docs/owner-signing.md) · [Nova build](docs/sukisu-2026121600.md) · [Run a check](#run-a-check) · [Updates](docs/updates.md)

> [!IMPORTANT]
> This is an independent project. The **clean reference build** contains no SukiSU, SUSFS or KPM. Rehearsals use test keys and export reports. The separate [owner workflow](docs/owner-signing.md) prepares an OTA using a local signer and a prior full test. No workflow touches a phone. Individual kernel files and test packages are not installable releases.

## Current target

| Component | Selection |
| --- | --- |
| Phone | Google Pixel 11 Pro XL · `kodiak` |
| Kernel | `spacecraft` · ARM64 · 4 KiB pages |
| Source of truth | [Reviewed source lock](config/kodiak.json) |
| Baseline release | GrapheneOS `2026121600` · Linux `6.18.67` |
| Build service | GitHub-hosted Ubuntu 24.04 x64 |
| Output | Verified research bundle, checksums and GitHub provenance |

**Hardware result** · On one Pixel 11 Pro XL running GrapheneOS `2026121600`, [the Nova `argv` profile](docs/argv.md#hardware-result) booted through Custota with the bootloader locked and both owner signing identities intact. Manager showed **Working**. The tester confirmed root in one app and then disabled that grant. This profile includes the startup fix and diagnostic counters. The [original driver](docs/hardware-2026121600.md) failed the Manager check.

**Clean reference** · [Run 50682107086](docs/baseline-2026121600.md) passed all 403 driver signature checks. The kernel configuration matched the official release. The report lists the differences in the build ID, certificate and driver type metadata.

**OTA rehearsal** · [Run 50796256338](docs/ota-2026121600.md) verified two full test packages, both Custota signatures and all 386 driver placements. These disposable packages were checked offline.

**Original Nova** · [Build and OTA results](docs/sukisu-2026121600.md) passed: unchanged upstream driver, no SUSFS, 403 verified module signatures and a complete Custota rehearsal with 386 driver placements. The kernel archive has GitHub provenance.

**Original owner-signed OTA** · [Package and independent verification](docs/owner-2026121600.md) passed using the existing owner signing identities. Firmware assembly ran on Actions. Private keys remained local.

## Run a check

1. Open [Preflight](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/workflows/preflight.yml). Choose **Run workflow** on `main`.
2. Review the summary. Look for the release, both source revisions, module counts and a successful Kleaf analysis. Copy the numeric **Preflight ID**.
3. Open [Build baseline](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/workflows/baseline.yml). Choose the same `main` commit and paste the ID. The build rejects outdated checks and repeats the input checks on its own VM.
4. Wait for **both** jobs to pass. Download the artifact from the run summary and [verify it](docs/artifacts.md).
5. To compare it with the original release, enter the **build** run ID in [Compare a build](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/workflows/compare.yml). This reads an existing artifact without recompiling.

If anything fails, stop and open the first failed step. [Troubleshooting](docs/troubleshooting.md) explains what the checks mean. No workflow automatically reruns a failed build.

## Why this repository exists

A generic version such as `android17-6.18` does not identify a Pixel kernel. The published drivers record two different Git commits, one for the Android common kernel and one for the Pixel source tree. We verify the official release, read both IDs and compare them with the lock before using a compiler.

For the initial reference, the 403 modules split into 310 Pixel drivers and 93 common modules. The release-specific [source notes](docs/sources.md) explain why checking out a tag by name would select different inputs.

## Routine maintenance

| I want to… | Start here |
| --- | --- |
| Check for a newer stable release | [Check for updates](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/workflows/updates.yml) |
| Test a clean kernel against an actual OTA and Custota | [Inspect inputs and rehearse](docs/ota.md) |
| Compare Nova source versions without building them | [Review Nova](docs/nova.md) |
| Inspect and build the original Nova driver | [SukiSU build](docs/sukisu-build.md) |
| Investigate Manager detection with passive kernel counters | [Diagnostic build](docs/diagnostic.md) |
| Review the startup fix and hardware test | [Argument reader](docs/argv.md) |
| Verify a Nova build against the real OTA and Custota | [Nova OTA validation](docs/sukisu-ota.md) |
| Prepare an OTA with existing owner keys kept on the PC | [Owner signing](docs/owner-signing.md) |
| Review and adopt a proposed profile | [Update guide](docs/updates.md) |
| Understand which revisions and files are trusted | [Source notes](docs/sources.md) |
| Check the archive and signing certificate | [Artifact guide](docs/artifacts.md) |
| Review permissions and signing boundaries | [Security model](SECURITY.md) |
| Diagnose an Actions failure | [Troubleshooting](docs/troubleshooting.md) |

All workflows run on demand. Private owner signing keys remain on the owner's PC; none are stored in the repository or Actions secrets. No unattended publication is configured.

## Scope and license

The baseline is the control for SukiSU compatibility work. The separate [Nova review](docs/nova.md) only reads metadata. An accepted kernel build establishes that the toolchain produced a coherent set of files. Hardware testing and an OTA upgrade cycle are separate milestones.

Project scripts use [GPL-2.0-only](LICENSE). Upstream sources and components retain their respective licenses. This project is independent of Google, GrapheneOS and SukiSU.
