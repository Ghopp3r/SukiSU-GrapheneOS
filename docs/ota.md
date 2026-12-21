# Verify a kernel against a full OTA

[Home](../README.md) · [OTA compatibility workflow](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/workflows/ota.yml) · [Results for 2026121600](ota-2026121600.md) · [Kernel verification](artifacts.md)

This test answers a specific question. Can the clean kernel and its matching drivers travel together in a verified full OTA with Custota metadata?

**No device is involved.** The workflow accepts only numeric run IDs. It never takes an owner key, accepts a custom OTA URL or exports a flashable package.

## 1. Inspect the inputs

Open **OTA compatibility** on `main`. Set **build_id** to a successful [Build baseline](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/workflows/baseline.yml) run for the current profile. Leave **check_id** empty. The baseline archive must still be available.

Review `inspection.json` and the run summary. Check the kernel release, driver counts, available space in the dynamic partition group and the input hashes. Copy the **Inspection ID**. This pass does not generate keys or assemble any OTAs.

## 2. Rehearse the update

Run **OTA compatibility** again on the same commit with the same **build_id**. This time enter the successful **Inspection ID** in **check_id**. Any change to the repository commit, source OTA or kernel archive invalidates the inspection.

The runner creates two disposable full packages using a single temporary pair of AVB and OTA signing keys.

| Package | Contents |
| --- | --- |
| Control | Verified public GrapheneOS OTA, original kernel and drivers, Custota and OEMUnlockOnBoot integrated using the pinned upstream setup |
| Candidate | Same inputs, with the previously attested clean kernel and its corresponding signed drivers |

The actual kernel is never recompiled by this workflow. Both archives, their signatures and the temporary keys stay within the job. The only exported file is `rehearsal.json`.

## What has to match

| Partition | Check |
| --- | --- |
| `boot` | The embedded kernel matches the attested bundle. The partition size stays fixed. |
| `vendor_kernel_boot` | 197 early driver files and exactly the expected device trees |
| `system_dlkm` | 69 signed driver files, original load order and blocklist |
| `vendor_dlkm` | 120 signed driver files, load order, blocklist and device-specific configuration |
| `vbmeta` | Signed with the test key, verification flags intact, rollback fields unchanged, only expected descriptors differ |

There are 386 placements and 385 distinct drivers. `zsmalloc.ko` occurs in two images. The [18 unused outputs](../config/ota.json) stay out of the package. Driver directories are checked after the candidate has been signed and extracted again.

The tool compares the complete set of 38 payload targets, including `init_boot`, firmware and the radio. Relative to the control, exactly the five partitions above must change. The trial checks the declared capacity of the dynamic partition group. EROFS layout and compressed sizes can change on repacking. Drivers, unrelated file contents and security labels are checked separately.

## Custota checks

The verifier reads both ZIP and protobuf metadata, checks the payload file and header hashes, verifies the signed Custota metadata against the test OTA certificate and hashes all seven byte ranges. It checks the system and recovery trust stores, Custota APK and permission XML files, and rejects an unrelated signer.

[Custota 6.13](https://github.com/chenxiaolong/Custota/blob/v6.13/app/src/main/java/com/chiller3/custota/updater/UpdaterThread.kt#L645-L671) can offer a full OTA with the same build fingerprint when its verified vbmeta digest differs from the running digest. The report models this decision using the two test results. It does not launch Android or exercise the app UI.

## Reading the result

A successful trial establishes package-level compatibility under disposable trust. The generated OTAs do **not** belong to an existing device's signing chain. This test cannot prove available snapshot storage, a successful Android installation, verified boot on hardware, driver behavior, user-data retention or a successful merge.

For another release, review both [the kernel lock](../config/kodiak.json) and [the public OTA pins](../config/ota.json). Verify the official package and its public signing material independently. Review any change to the module inventory or metadata before running a new inspection.

## Check an existing owner-signed package offline

Use this optional read-only check for a rootless package that still has the official kernel and drivers. It expects the original full ZIP, a separate owner-signed ZIP with its `.csig` and `kodiak.json` in the same folder, two **public** verification files, the pinned Custota module ZIP and the expected vbmeta digest from an independent record. Never provide a private key. Keep these files outside the repository.

Use Linux or WSL with Python 3.12 or later and trusted versions of `avbroot`, `afsr` and `custota-tool` on the PATH. Reserve sufficient temporary disk space to verify the full payload and inspect the system image. Point `TMPDIR` at disk storage if necessary.

```sh
python3 -B scripts/verify_existing.py \
  --official /path/to/official-ota.zip \
  --package /path/to/existing-ota.zip \
  --avb-public-key /path/to/public-pkmd.bin \
  --ota-certificate /path/to/public-ota.crt \
  --custota-zip /path/to/Custota-6.13-release.zip \
  --expected-vbmeta "$RECORDED_VBMETA"
```

The check runs without network requests, signing or packaging. It compares both trust stores and the embedded Custota files. Only `system`, `vendor`, `vendor_boot` and `vbmeta` may differ from the official release in this mode. The temporary trial with a different kernel is verified by the hosted workflow separately.

## References

- [GrapheneOS release verification](https://grapheneos.org/install/cli)
- [avbroot](https://github.com/chenxiaolong/avbroot/tree/v3.41.1) and [afsr](https://github.com/chenxiaolong/afsr/tree/v2.2.0)
- [Upstream system app integration](https://github.com/chenxiaolong/my-avbroot-setup/tree/79bc53b7ef168ecc40c26435f312aee7f5498146)
- [A/B OTA package metadata](https://github.com/chenxiaolong/avbroot/blob/v3.41.1/avbroot/protobuf/ota_metadata.proto) and [payload schema](https://github.com/chenxiaolong/avbroot/blob/v3.41.1/avbroot/protobuf/update_metadata.proto)
