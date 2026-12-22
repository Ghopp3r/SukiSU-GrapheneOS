# Update GrapheneOS and security patches

[Home](../README.md) · [Check stable](#check-stable) · [Kernel](#choose-the-kernel) · [OTA](#verify-the-ota) · [Signing](#sign-and-receive) · [Custota](#install-with-custota)

Use this guide for an existing owner-signed Pixel 11 Pro XL (`kodiak`). Back up important data off the phone. Keep the enrolled AVB key and the existing OTA key and certificate.

**How updates arrive.** Run the upstream check on demand. GitHub Actions verifies the official inputs and builds the firmware. You review the changes, sign locally and copy the update to the phone. Custota can check its selected directory automatically. The directory cannot fetch a new release from GitHub.

## Check stable

1. Start with a clean, current `main` checkout. In [Check for updates](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/workflows/updates.yml), choose **Run workflow** on `main`.
2. Wait for success. Open `update-review.json` in the `proposed-profile` artifact. Compare the build number and security patch date with the [GrapheneOS release notes](https://grapheneos.org/releases#changelog).
3. Use the table below. A newer build can contain important fixes even if the Android security patch date stays the same.

| Result | Next step |
| --- | --- |
| `update_available: false` | Stop. The checked-in files match stable. |
| New build, `kernel_inputs_unchanged: true` | Review the new OTA. Check whether the last release kernel can be reused. |
| New build, `kernel_inputs_unchanged: false` | Review the changes and build a fresh kernel. |
| Changed signer, older patch, timestamp or rollback index | Stop and investigate. Keep the existing trust and rollback protections. |

The check verifies the signed tags, kernel revisions, driver layout and full OTA. The security patch date comes from authenticated OTA metadata. Use the same full update process for a ROM upgrade and a security patch.

### Review the proposed files

Run commands from the repository root. Replace uppercase placeholders with the numeric run IDs or values from your runs. Use Python 3.14 and an authenticated GitHub CLI. On Windows, use `python` if `python3` is unavailable.

```sh
python3 -B scripts/adopt_update.py --run CHECK_RUN_ID
```

Review [kernel inputs](../config/kodiak.json), [OTA and security metadata](../config/ota.json) and [Nova integration](../config/sukisu.json) together. The preview changes nothing. After you approve the diff, apply it locally.

```sh
python3 -B scripts/adopt_update.py --run CHECK_RUN_ID --apply
git diff -- config
python3 -B -m unittest discover -s tests -q
git add -- config/kodiak.json config/ota.json config/sukisu.json
git diff --cached --check
python3 -B scripts/audit.py
```

Commit and push the reviewed changes to `main`. Keep that commit fixed from OTA inspection through download. A new kernel family, partition layout or signing key requires separate review against the [official instructions](https://grapheneos.org/build).

## Choose the kernel

**Reuse** is possible for the `release` profile when only the OS version and platform manifest commit changed. The signed prebuilt, image, kernel revisions, dependencies, Nova source and startup patch must still match. Use the previous successful kernel run ID if its attested archive is available. The [2026121600 build](release.md#build-evidence) used `51058456354`.

**Rebuild** if an input changed, the artifact expired or you changed the startup fix.

1. Open [SukiSU build](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/workflows/sukisu.yml). Select `release` and `stage`. Leave `check_id` empty.
2. When the run pauses, review its preflight artifact. Check the commit, source ZIP, Manager and [patch hashes](../config/release.json), generated configuration and the single modified Nova file.
3. Within 30 minutes, run the same workflow with `release`, `approve` and the waiting stage ID as `check_id`. The stage rechecks its inputs and compiles on the same VM.
4. Wait for **kernel** and **provenance** to pass. Keep the **stage ID** as your kernel build ID. The approval job contains no kernel.

<details>
<summary>Need more review time or want to verify the archive locally?</summary>

Use mode `standard` twice on the same commit, first without a check ID and then with the completed inspection ID. This uses a fresh VM for the build.

Download the kernel artifact with its `SHA256SUMS` and the [pinned Nova source ZIP](https://codeload.github.com/SukiSU-Nova/SukiSU-Nova/zip/1439545f12bffe0263690ba862139b70ee5f20cf). Check the upstream commit against [sukisu.json](../config/sukisu.json). The local verifier needs OpenSSL and LZ4. Use the full Git commit of the kernel run.

```sh
python3 -B scripts/review_sukisu.py /private/bundle --release --source-zip /private/nova-source.zip --commit KERNEL_COMMIT
```

For an earlier eligible kernel, add `--allow-platform-update`. A kernel archive cannot be installed in Custota.

</details>

## Verify the OTA

1. Run [SukiSU OTA compatibility](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/workflows/sukisu_ota.yml) on `main`. Set `variant=release` and `build_id` to the kernel run ID. Leave `check_id` empty.
2. Review `inspection.json`. Check the target OS, kernel source release, corresponding driver files, release patch and module signatures.
3. Run the same workflow again with the same inputs and the **OTA inspection ID** as `check_id`. This creates two test packages under disposable keys. Confirm the rehearsal passed all partition, certificate and Custota checks. Keep the **rehearsal run ID** for signing.

## Sign and receive

Use a fresh private directory outside the repository. Replace the sample paths below. The utilities use the repository maintainer's GitHub account. The hosted runner assembles the firmware. Only the local signer reads your private keys.

<details>
<summary>One-time local setup</summary>

Create a private `identity.json` with these nine fields. Use absolute paths and forward slashes in JSON on Windows. Do not include passwords.

| Fields | Values |
| --- | --- |
| `avbroot`, `openssl`, `custota_tool` | Verified executable paths. Use OpenSSL with ML-DSA-65 support. On Windows the Custota tool path is inside Ubuntu WSL. |
| `avb_private`, `ota_private` | Paths to the existing encrypted signing keys |
| `avb_public`, `ota_certificate` | Paths to the enrolled public AVB metadata and existing OTA certificate |
| `expected_avb_public_sha256`, `expected_ota_certificate_sha256` | Fingerprints from a trusted record of the installed system |

</details>

**1. Prepare and test.** Point `--kernel` at the verified inner `.tar.zst` file. The helper creates disposable test keys and a private delivery identity. Keep the session directory private.

```sh
python3 -B scripts/prepare_signing.py --identity /private/identity.json --kernel /private/kernel.tar.zst --rehearsal REHEARSAL_ID --output /private/session
python3 -B scripts/owner_signer.py --config /private/session/pilot.json --fixture-pass-file /private/session/fixture/fixture.pass
```

**2. Sign.** Wait for the pilot's Actions run to finish successfully. The signer checks the pilot and decrypts its test report before prompting for the passphrase. Enter it only at the hidden terminal prompt.

```sh
python3 -B scripts/owner_signer.py --config /private/session/owner.json
```

**3. Receive.** Wait for **package** and **provenance** to succeed. Download promptly. The encrypted files have a one-day retention setting. Keep `transport/delivery.agekey` until the result is verified and backed up.

```sh
python3 -B scripts/receive_ota.py --config /private/session/owner.json --output /private/result
```

The receiver checks the encrypted and original files, signatures, AVB policy and all seven Custota ranges before creating `/private/result/Custota`. An interrupted download can resume in the same directory. Stop on any verification failure.

## Install with Custota

1. Confirm the previous merge finished. Turn off **Automatically install updates** and **Allow reinstall** while testing.
2. Copy the full OTA ZIP, matching `.zip.csig` and finally `kodiak.json` into one local folder. Keep the filenames unchanged.
3. In **Custota → OTA installation source**, select the directory containing `kodiak.json`. If you change folders, select the new one. Check for the expected update, choose **Install** and reboot only after success.
4. After reboot, verify the expected slot, locked bootloader, AVB identity, system OTA certificate and running vbmeta digest against `candidate/verification.json`. Confirm global `MergeCompleted` and successful cleanup. Open Nova Manager and check **Built-in / Working**.

<details>
<summary>Optional checked USB transfer</summary>

Use the exact USB serial of the target Pixel. The first command checks the package and phone. The second copies the three files to `/sdcard/Custota/Nova`, verifies hashes and replaces the manifest last.

```sh
python3 -B scripts/custota_folder.py --config /private/session/owner.json --output /private/result --serial PIXEL_SERIAL
python3 -B scripts/custota_folder.py --config /private/session/owner.json --output /private/result --serial PIXEL_SERIAL --copy
```

If you previously selected a version-specific folder, select `Internal storage/Custota/Nova` once after the first verified copy. The helper never issues an install, unlock or reboot command.

</details>

For future updates you can enable **Automatically check for updates**. [Custota 6.13](https://github.com/chenxiaolong/Custota/blob/v6.13/app/src/main/java/com/chiller3/custota/updater/UpdaterJob.kt) requests a check every six hours. Android may defer it. Automatic installation can start when a new manifest appears. Leave **Allow reinstall** off to prevent repeated installs. A changed signed vbmeta [can make the same OS version eligible](https://github.com/chenxiaolong/Custota/blob/v6.13/app/src/main/java/com/chiller3/custota/updater/UpdaterThread.kt).
