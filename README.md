# SukiSU Nova for GrapheneOS

**Pixel 11 Pro XL** · `kodiak` · [Update guide](docs/updates.md) · [Build and test results](docs/release.md)

An independent build that integrates SukiSU Nova with the GrapheneOS kernel. GitHub Actions builds the kernel and full OTA. The private signing keys stay on your PC. Custota installs the update from a local folder.

## Verified release

| GrapheneOS | Security patch | Kernel | Nova driver | Custota |
| --- | --- | --- | --- | --- |
| [2026121600](https://grapheneos.org/releases#2026121600) | 2026-12-05 | 6.18.67 | 35001-6 | 6.13 |

The `release` profile booted on a locked Pixel with both signing identities intact. Snapshot merge completed and Nova Manager showed **Built-in / Working**.

The [startup fix](config/nova-release.patch) changes one Nova source file so the driver recognizes Zygote and finds Manager. The release includes no diagnostic counters, SUSFS or KPM. The signed Manager APK is unchanged.

## Next update

1. Run [Check for updates](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/workflows/updates.yml) on `main`.
2. [Review the result](docs/updates.md#check-stable) to see whether a new kernel is needed.
3. [Prepare and sign the OTA](docs/updates.md#verify-the-ota), then [deliver it to Custota](docs/updates.md#install-with-custota).

> [!IMPORTANT]
> Use the signing identities already trusted by the phone. Never flash the kernel archive. GrapheneOS marks [Pixel 11 Pro XL support](https://grapheneos.org/releases#kodiak) as experimental. [Security and privacy](SECURITY.md)
