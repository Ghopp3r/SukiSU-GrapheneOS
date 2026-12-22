# Build and test results

[Home](../README.md) · [Update guide](updates.md) · [Security](../SECURITY.md)

## Device test

GrapheneOS `2026121600` · Android security patch `2026-12-05` · Pixel 11 Pro XL · Linux `6.18.67`

| Check | Result on one Pixel |
| --- | --- |
| Custota 6.13 | The full update installed from a local folder. All 38 target partition hashes matched. |
| Verified boot | The bootloader stayed locked. The signed vbmeta digest matched the package. The AVB public key and system OTA certificate matched the previous installation. |
| Android | The user profile unlocked with file encryption active, verity and SELinux enforcing. |
| Snapshots | Global merge completed in 28.58 seconds. Cleanup succeeded. |
| Nova | Manager 35000 reported **Built-in / Working** and driver **35001-6** after a cold launch. |

Manager communication passed on `release`. A separate app root test passed on the earlier `argv` build. That test has not been repeated on this release. Zygisk has its own status in Manager.

## What changed

**Kernel integration.** The build checks the signed [GrapheneOS manifest](https://github.com/GrapheneOS/platform_manifest/blob/2026121600/default.xml) and device prebuilts. The [kernel lock](../config/kodiak.json) pins the Pixel and Android common revisions recorded in the shipped modules, plus the dependency manifest. Kbuild integrates the [pinned Nova source](../config/sukisu.json) into the ARM64 `spacecraft` kernel.

**Startup fix.** The original driver missed Zygote startup. The [patch](../config/nova-release.patch) changes only `kernel/runtime/ksud_integration.c`. It preserves ARM64 user pointer tags and permits bounded reads that can load a page in the sleepable syscall path. Empty or truncated arguments cannot match. Manager authentication and permission policy are unchanged. The build [checks the original and patched bytes](../config/release.json) and reverses the patch on a temporary copy.

**Firmware.** The OTA carries the matching kernel and drivers, Custota and OEMUnlockOnBoot. Compared with the previous instrumented package, only `boot`, `vendor_kernel_boot`, `system_dlkm`, `vendor_dlkm` and `vbmeta` changed. The 6,890 kernel settings and 11 board and module configuration files matched.

## Build evidence

| Stage | Verified result |
| --- | --- |
| [Stable](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/runs/51064202266) | The signed reference and full OTA matched all three input files. |
| [Kernel 51058456354](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/runs/51058456354) · [Approval](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/runs/51060531562) | Reviewed 1,042 upstream entries. Verified 403 module signatures and GitHub provenance. |
| [Inspection](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/runs/51079429662) · [Rehearsal](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/runs/51079959252) | Two full test packages, 386 driver placements and seven signed ranges per OTA passed. |
| [Pilot](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/runs/51082959437) · [Final OTA](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/runs/51085208452) | The original keys signed the release locally. The encrypted package was received and verified privately. |

<details>
<summary>Exact inputs and SHA-256 checksums</summary>

| Item | Value |
| --- | --- |
| Kernel build commit | [f467e08](https://github.com/Ghopp3r/SukiSU-GrapheneOS/commit/f467e0843a3cea28e444c51a7fefbde77dc72afd) |
| Packaging commit | [d8ee125](https://github.com/Ghopp3r/SukiSU-GrapheneOS/commit/d8ee1254c9b014484da4db926206336a7200a640) |
| Nova source | [1439545](https://github.com/SukiSU-Nova/SukiSU-Nova/commit/1439545f12bffe0263690ba862139b70ee5f20cf) |
| Startup patch | `991581ac2897a4cc6382465c68a5b95fdec96fd53727cccb3467b3d2f57eb7ea` |
| Kernel archive | `a809b5af0bfa900ff55f0f141d37e30816e5a7ba55b17277cfa6f317eb22ccc5` |
| Image.lz4 | `9d2758c74f2fe6fcaabce0e00ee2a3c857957ea25ea7482ad44f665185723084` |

</details>

## Build profiles

Use **release** for routine updates. The other profiles are for comparison and investigation.

| Profile | Purpose |
| --- | --- |
| `release` | Nova with the startup fix, no added diagnostics, SUSFS or KPM |
| `baseline` | Separate reference kernel without Nova |
| `original` | Original Nova driver without the startup fix |
| `diagnostic` | Original driver with 66 investigation counters |
| `argv` | Startup fix with 78 investigation counters |

Keep each kernel with its own signed drivers. Use the signed vbmeta digest to distinguish installed builds with the same Linux version string.
