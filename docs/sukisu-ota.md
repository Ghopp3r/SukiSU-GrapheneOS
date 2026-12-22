# Verify Nova with the real OTA

[Home](../README.md) · [Build Nova](sukisu-build.md) · [SukiSU OTA compatibility](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/workflows/sukisu_ota.yml) · [Shared OTA checks](ota.md)

The [2026121600 Nova rehearsal](sukisu-2026121600.md) passed. Its report records the archive identity, checks performed, partition sizes and limits of the result.

This workflow takes an existing, successful Nova build. It checks the original driver source, kernel configuration, board files and every module signature against the pinned inputs. It then checks the complete official OTA for the same release. It never recompiles the kernel.

## Inspect before packaging

1. Complete both jobs in **SukiSU build** and keep its numeric run ID. Select the same variant throughout the inspection, rehearsal and signing steps. The [diagnostic profile](diagnostic.md) has a separate archive and checks all event names.
2. Run **SukiSU OTA compatibility** on `main`. Set **build_id** to that ID. Leave **check_id** empty.
3. Review `inspection.json`. It must identify the expected Nova commit, all 403 signed modules, 386 OTA module placements and only the selected Nova configuration changes.
4. Run the same workflow on the same repository commit with the same **build_id**. Set **check_id** to the successful OTA inspection ID.

The second pass uses the shared [OTA rehearsal](ota.md) with a Nova-specific archive verifier. It creates a control with the official kernel and a candidate with Nova. Both use one disposable signing identity and the pinned Custota integration. Only a JSON report leaves the runner. No test firmware or private keys are exported.

Relative to the control, exactly `boot`, `vendor_kernel_boot`, `system_dlkm`, `vendor_dlkm` and `vbmeta` must change. The final signed package is extracted again. Kernel bytes, all installed module bytes, load order, labels, unrelated file contents, AVB flags, rollback fields, Custota signatures and update metadata are checked.

The original Nova Manager is distributed separately from the OTA. Its official download and verified identity are recorded in the kernel bundle. See the [argv hardware result](argv.md#hardware-result) for the separate Manager and root checks.

## Locked bootloader and existing keys

Three signing roles are separate:

| Role | Key used |
| --- | --- |
| Kernel modules | A build-generated key. Its public certificate is embedded in the corresponding kernel. The kernel and modules travel together. |
| Android Verified Boot | The device owner's existing AVB key for a real release. The rehearsal uses a disposable ML-DSA-65 key. |
| OTA and Custota metadata | The owner's existing OTA key and certificate for a real release. The rehearsal uses a disposable RSA-4096 key and certificate. |

An Actions kernel archive is not an installable update. To prepare a real update for an already locked device, packaging must retain its enrolled AVB identity and existing system and recovery OTA trust stores. Owner keys remain outside GitHub. A successful test under temporary keys does not establish that an owner-signed release is ready.

The repository does not change verification flags, enroll a different key, operate a bootloader or contact a phone. The rehearsal cannot establish a successful boot, Nova initialization, Manager authorization, driver behavior, Custota installation or snapshot merge on hardware.

## Independently inspect a downloaded kernel bundle

Use Python 3.14 or later with GitHub CLI, OpenSSL and `lz4`. For read-only inspection on a desktop, the Python `lz4` package can replace the `lz4` executable. Supply the original source ZIP identified by [the Nova lock](../config/sukisu.json).

```sh
python3 -B scripts/review_sukisu.py /path/to/downloaded-artifact \
  --commit FULL_BUILD_REPOSITORY_COMMIT \
  --source-zip /path/to/original-nova-source.zip
```

The verifier checks provenance, checksums, the complete original source inventory, the embedded module certificate and every module signature. It reads the archive without executing its contents. The hosted OTA inspection additionally compares all non-Nova kernel settings and board files with the verified official release.
