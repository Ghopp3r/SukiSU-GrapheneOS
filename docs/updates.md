# Update GrapheneOS, the kernel or a security patch

[Home](../README.md) · [Kernel build](release.md) · [OTA checks](sukisu-ota.md) · [Signing](owner-signing.md) · [Local delivery](custota.md)

These instructions are for an existing owner-signed Pixel 11 Pro XL (`kodiak`) with a locked bootloader. Keep an off-device backup and the existing AVB and OTA keys. A stock GrapheneOS package uses different signing identities.

## 1. Check stable

Start on a clean, up-to-date `main` checkout. Run [Check for updates](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/workflows/updates.yml) or use GitHub CLI from the repository.

```sh
gh workflow run updates.yml --ref main
gh run list --workflow updates.yml --limit 3
```

Open your run and wait for success. The workflow reads the [stable channel](https://releases.grapheneos.org/kodiak-stable), checks signed platform and kernel tags, resolves the module source revisions and verifies the full OTA with the pinned GrapheneOS AVB and OTA identities. It checks the security patch, timestamp, rollback index, driver placement and integration files. It checks the channel again at the end.

The result is a review artifact. No commit, build, signing request or installation starts automatically.

## 2. Review the proposal

Use the numeric ID of **Check for updates**. Replace `RUN_ID` in the commands below.

```sh
python3 -B scripts/adopt_update.py --run RUN_ID
```

If all inputs match, stop here. Otherwise compare the preview with the [official release notes](https://grapheneos.org/releases). Review these files together.

| File | What to check |
| --- | --- |
| [kodiak.json](../config/kodiak.json) | Release, platform and prebuilt commits, kernel banner, common and Pixel revisions, manifest and driver counts |
| [ota.json](../config/ota.json) | Full OTA digest, size, timestamp, security patch level, partition count and verified AVB rollback index |
| [sukisu.json](../config/sukisu.json) | Hashes of the three kernel files used for integration. The selected Nova driver, Manager and feature settings stay pinned. |

After review, apply the proposal locally. It checks the workflow, owner, branch, commit, artifact digest and live channel. It refuses to overwrite a dirty checkout or adopt a trust change.

```sh
python3 -B scripts/adopt_update.py --run RUN_ID --apply
git diff -- config
python3 -B -m unittest discover -s tests -q
git add -- config/kodiak.json config/ota.json config/sukisu.json
git diff --cached --check
python3 -B scripts/audit.py
```

Commit and push the reviewed changes to `main`. Keep that commit fixed throughout the OTA inspection, rehearsal, pilot, owner session and download. A new review is required if those inputs move.

## 3. Decide whether to rebuild

| Change | Next step |
| --- | --- |
| OS or security update, identical signed kernel inputs | If `kernel_inputs_unchanged` is true, try the last successful **release** kernel run. Only the OS version and platform manifest commit may differ. The attested artifact must still be available. |
| New kernel, prebuilt, Pixel drivers, common tree, toolchain manifest, build settings or startup patch | [Stage a fresh release kernel](release.md). Inspect the receipt and approve the waiting run. Use the stage ID after both jobs pass. |
| Same OS, new Nova fix | Keep the official OS pins. Review the new patch, source hashes and tests. Build a fresh kernel. |
| New Android or kernel family, changed signer, partition layout or module overlap | Stop for a source and layout review. Follow the [GrapheneOS verification guide](https://grapheneos.org/build) for key rotations. Keep existing checks in place. |

An earlier kernel can be reused only when the release source, patch, signed prebuilt, image, kernel revisions, module counts and dependency manifest still match. The OTA check compares the actual board files and drivers again. If the artifact expired, rebuild it.

## 4. Prepare the full update

1. Run [SukiSU OTA compatibility](sukisu-ota.md) with `release` and the successful kernel run ID. Review the inspection and repeat with its check ID for the two-package rehearsal.
2. Follow [owner signing](owner-signing.md). The pilot uses disposable keys. The final package uses your existing keys. The signing tool checks the reviewed rollback index for this OS release.
3. [Receive and deliver the update locally](custota.md). Verify the target image and global snapshot merge after reboot.

## What runs automatically

GitHub Actions handles verification and packaging after each deliberate dispatch. Custota can periodically check a local folder and optionally install an approved update placed there. The folder does not fetch files from GitHub. The owner controls adoption of a new source revision, signing and delivery. There is no public update server or unattended signing key.

## Updating Nova separately

Use [Review Nova](nova.md) and review any new upstream commit independently. Check the original ZIP, driver inventory, Manager APK and its signing certificate, version metadata and the [release patch](../config/nova-release.patch). Review the [preimage and final file hashes](../config/release.json) after rebasing. Keep historical diagnostic profiles tied to their own reviewed upstream revision. An OS update never selects a new root implementation implicitly.
