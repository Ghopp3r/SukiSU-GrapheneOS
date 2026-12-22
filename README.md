# SukiSU Nova for GrapheneOS

**Pixel 11 Pro XL** · `kodiak` · GrapheneOS `2026121600` · Linux `6.18.67` · Custota `6.13`

[Kernel](docs/release.md) · [OTA checks](docs/sukisu-ota.md) · [Signing](docs/owner-signing.md) · [Custota](docs/custota.md) · [Security updates](docs/updates.md)

An independent, owner-signed build for one Pixel model. GitHub Actions compiles the kernel and assembles the OTA. The owner keeps the private signing keys locally and installs updates through a Custota folder.

## What changed

| Component | Change |
| --- | --- |
| GrapheneOS kernel | Build the pinned Nova driver into the `spacecraft` kernel and ship its matching modules. |
| Nova | [One source file](config/nova-release.patch) preserves ARM64 pointer tags and reads startup arguments safely when a page must be loaded. This lets Nova recognize Zygote and find Manager. |
| OTA | Verify the official full update, include Custota and OEMUnlockOnBoot, then sign with the existing owner identities. |

Use the **`release`** profile. It includes the startup fix without diagnostic counters, SUSFS or KPM. The original signed Manager is unchanged.

**[Release 2026121600](docs/release-2026121600.md)** · Kernel, OTA rehearsal, owner signing and independent verification passed. The [instrumented build](docs/argv.md#hardware-result) booted locked and passed an app root test. The release build still needs a device test.

> [!IMPORTANT]
> A kernel archive cannot be flashed as an OTA. A locked device must already trust the matching owner keys. No workflow flashes a phone, changes bootloader state or grants root. Root access changes the security model of the device.

## Start here

1. [Check stable](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/workflows/updates.yml) and review the [pinned sources](docs/sources.md).
2. [Stage and approve the release kernel](docs/release.md). Verify the attested archive.
3. [Rehearse the full update](docs/sukisu-ota.md), then complete the [signing pilot and owner build](docs/owner-signing.md).
4. Receive the encrypted result and follow the [local Custota guide](docs/custota.md). Keep a current backup off the phone.

[Security](SECURITY.md) · [Troubleshooting](docs/troubleshooting.md) · [Build history](docs/history.md) · [License](LICENSE)
