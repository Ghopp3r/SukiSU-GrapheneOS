# Update through a local Custota folder

[Home](../README.md) · [Prepare the signed OTA](owner-signing.md) · [Next security update](updates.md)

Use only a verified owner package for the existing locked Pixel. Keep a current backup off the phone. This procedure needs no server, bootloader unlock, fastboot flash or Manager installation action.

## The three files

After [receiving the signed package](owner-signing.md#receive-and-verify), open the generated `Custota` subdirectory. It contains exactly three files.

| File | Purpose |
| --- | --- |
| `kodiak-…-release-…-mldsa65.zip` | Owner-signed full OTA |
| Same filename with `.csig` appended | Signed Custota metadata for that exact ZIP |
| `kodiak.json` | Local manifest that selects the two files |

Keep the files together and their names unchanged. The kernel archive, encrypted transfer files and signing session stay on the PC.

## First use

1. Confirm the previous update finished merging, charge the phone, check storage and back up your data. Leave **Automatically install updates** and **Allow reinstall** off during initial testing.
2. Copy the three files into a dedicated local directory, for example `Internal storage/Custota/Nova`. Copy the manifest last. For a checked transfer, use the optional helper below.
3. In Custota, open **OTA installation source**, choose the local folder, and grant access to that folder. Select the directory containing `kodiak.json`.
4. Check for updates. Confirm the expected package before choosing Install. Wait for Custota's completion notification. If installation fails, stop and retain the error details.
5. Use **Reboot** only after successful installation. Keep the phone powered during the first boot and snapshot merge.

Two packages can share the same OS fingerprint. [Custota 6.13](https://github.com/chenxiaolong/Custota/blob/v6.13/app/src/main/java/com/chiller3/custota/updater/UpdaterThread.kt) also compares the signed vbmeta digest. Leave **Allow reinstall** off. Enabling it with automatic installation can cause repeated reinstalls.

## Optional USB transfer

The helper is local and opt-in. It requires an authorized ADB connection, the private owner configuration and the verified result directory. Use the exact USB serial of the target Pixel. Keep that value out of Git and public logs.

```sh
python3 -B scripts/custota_folder.py --config /private/session/owner.json --output /private/result --serial "$PIXEL_SERIAL"
```

This first command rechecks the local package. It reads boot state, signing identities and release metadata on the selected phone. If the checks pass and you want to publish the update to the local folder, add `--copy`.

```sh
python3 -B scripts/custota_folder.py --config /private/session/owner.json --output /private/result --serial "$PIXEL_SERIAL" --copy
```

The destination is `/sdcard/Custota/Nova`. The helper checks file hashes on the phone and replaces the manifest last. A different package using an existing filename is rejected. It never issues an install, root, unlock or reboot command. **Custota may start installation itself** if you have enabled automatic installation. Leave the feature off while testing.

## Future updates

Keep the same folder selected. Enable **Automatically check for updates** if desired. Custota [requests a periodic check every six hours](https://github.com/chenxiaolong/Custota/blob/v6.13/app/src/main/java/com/chiller3/custota/updater/UpdaterJob.kt). Android may defer the job. A local folder checks files already on the device. It cannot retrieve a new GrapheneOS release from GitHub.

For each new [security patch or OS release](updates.md), verify and sign the new package first. Copy the uniquely named ZIP and its signature, verify both, then publish the new manifest. Keep the previous verified package backed up on the PC. An old OTA can be rejected by rollback protection even with the same keys.

## After reboot

- Compare the running `ro.boot.vbmeta.digest` with `candidate/verification.json` and the AVB public digest with the recorded owner fingerprint. Verify `ro.boot.flash.locked=1`, device state `locked`, verity and SELinux enforcing, and the system OTA certificate. An owner key typically gives the yellow verified-boot state.
- Confirm the Owner profile unlocks and data is available. Look for global `MergeCompleted` and successful cleanup in the current update log. Individual partition messages alone cannot establish completion.
- Check Nova Manager separately. The release kernel has no diagnostic counters. A new build needs a fresh test on hardware.

If the signing identity, slot, system version or merge result is unexpected, stop. Do not select another OTA, unlock the bootloader or use a direct installation option to recover.
