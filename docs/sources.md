# Source selection

[Home](../README.md) · [Updates](updates.md) · [Security](../SECURITY.md)

The operating system target is **kodiak**. The kernel target is **spacecraft**. Google uses that kernel family for several Pixel 11 models. The Fold uses a different target. See the [GrapheneOS build instructions](https://grapheneos.org/build#kernel-11th-generation-pixels).

## Start with the shipped binaries

The runner downloads the GrapheneOS SSH signer list and compares its digest with [the reviewed trust file](../config/trust.json). It verifies two signed Git tags and checks that the platform manifest points to the exact prebuilt commit. A release label alone is insufficient.

The following records describe the initial `2026121600` profile.

| Input | Evidence |
| --- | --- |
| Platform | [Signed manifest](https://github.com/GrapheneOS/platform_manifest/blob/2026121600/default.xml) |
| Device prebuilts | [Signed device tree](https://github.com/GrapheneOS/device_google_spacecraft-kernels_6.18/tree/2026121600/grapheneos/spacecraft) |
| Pixel revision | [01af8a31a075](https://github.com/GrapheneOS/kernel_pixel/commit/01af8a31a075fab8d0586eb20dc660014b2d8955), recorded in 310 modules |
| Android common revision | [be612a641401](https://github.com/GrapheneOS/kernel_common-6.18/commit/be612a641401652253d2c5eb9298b494201c18a0), recorded in 93 modules and the Linux banner |
| Pixel dependency manifest | [39 pinned projects](https://github.com/GrapheneOS/kernel_pixel/blob/01af8a31a075fab8d0586eb20dc660014b2d8955/aosp_manifest.xml), including the nanopb runtime |

### Why the revisions differ

The general `kernel_pixel` release tag points to `5871912171b8`. The signed spacecraft drivers identify `01af8a31a075` instead. The latter includes the correct Malibu board rules and the nanopb runtime.

Even that Pixel commit lists `dd9e9d4ad39b` for `common` in its XML. The shipped kernel and common modules report `be612a641401`. The runner first checks the original manifest checksum and original common revision. It then writes a separate `resolved.xml` using the reviewed common hash. This leaves tracked upstream source files untouched. The two revisions do have [source differences](https://github.com/GrapheneOS/kernel_common-6.18/compare/be612a641401...dd9e9d4ad39b).

The short SCM values come from the release binaries. The full Git IDs are additional reviewed pins. An SCM prefix is not an independent signature on a source commit.

## How the VM works

* Fetch each revision directly by its full object ID. Avoid branch drift and lazy object downloads during compilation.
* Ensure the upstream workspace links resolve to the intended projects. Populate the nanopb runtime from the pinned nanopb checkout.
* Pass the effective manifest to Kleaf and resolve the distribution target with `cquery`. Preflight stops here.
* During an authorized build, run the [upstream spacecraft wrapper](https://github.com/GrapheneOS/kernel_pixel/blob/01af8a31a075fab8d0586eb20dc660014b2d8955/private/devices/google/spacecraft/build_spacecraft.sh). Its [distribution script](https://github.com/GrapheneOS/kernel_pixel/blob/01af8a31a075fab8d0586eb20dc660014b2d8955/private/devices/google/common/tools/build_dist.sh) signs flat module files with an ephemeral build key.
* Check the actual embedded configuration, module identities, version magic, load lists and detached signatures before packaging.

An exact hash match for a newly compiled image is not expected. Each build generates a fresh module signing key, and the kernel embeds its public certificate. The output supplies both image hashes for comparison.

## Future changes

Keep the clean profile available for comparison. Review changes in their own commits. Follow the [upstream coding conventions](https://github.com/GrapheneOS/kernel_pixel/blob/01af8a31a075fab8d0586eb20dc660014b2d8955/private/devices/google/common/workspace/root.AGENTS.md) for any kernel contributions. Use English for project documentation, code and log messages.
