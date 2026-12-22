# SukiSU Nova • release profile

[Home](../README.md) · [Startup fix](../config/nova-release.patch) · [Reviewed hashes](../config/release.json) · [Hardware evidence](argv.md#hardware-result)

[2026121600 verification report](release-2026121600.md) · Kernel build, provenance, both disposable OTA checks and private owner delivery passed.

Use **release** for the Pixel 11 Pro XL (`kodiak`). It uses the official GrapheneOS kernel sources selected by the signed release, the pinned upstream Nova driver and one compatibility patch. The Manager is the original signed APK. SUSFS, KPM and our diagnostic counters are absent.

## What changed

The patch edits only `kernel/runtime/ksud_integration.c` in Nova. Startup reads keep the original ARM64 user pointer and use a bounded copy that can fault in a page in the sleepable syscall path. The reader rejects inaccessible, empty or truncated arguments. Expected startup strings, Manager authentication, permission policy and descriptor lifetime stay unchanged.

The kernel integration adds the Kbuild entry, configuration fragment and pinned version metadata described in [the source notes](sukisu-build.md). The firmware path includes Custota and OEMUnlockOnBoot. It preserves the owner signing identities. The project makes no change to the phone's OEM unlocking toggle.

| Profile | Purpose | Counters |
| --- | --- | ---: |
| `release` | Startup fix applied directly to upstream | 0 |
| `original` | Unmodified driver for comparison | 0 |
| `diagnostic` | Investigation of the original failure | 66 |
| `argv` | Hardware-tested startup fix with instrumentation | 78 |

The instrumented build passed a root test on GrapheneOS 2026121600. Each release build needs its own device check. The kernel release string alone cannot distinguish profiles.

## Build with a review pause

1. Open [SukiSU build](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/workflows/sukisu.yml). Select `main`, `release`, mode `stage`, and leave the check ID empty.
2. Wait for **Wait for an independent approval of this inspection**. Download the preflight artifact. Compare the commit, source ZIP, release patch and Manager digests with Git. Check the generated configuration, the one changed driver file and the absence of diagnostic files. Stop on any discrepancy.
3. Within 30 minutes, run the same workflow with `release`, mode `approve` and the waiting **stage run ID** as check ID. The approval job validates the matching receipt. The original job rechecks its inputs before compiling on that same VM.
4. Use the **stage run ID** for all following steps. Wait for the kernel and provenance jobs to pass. The approval run contains no kernel.

If you need more time, use `standard` twice on the same commit, first without a check ID and then with the completed inspection ID. This prepares a fresh VM twice. A failed or expired stage needs a fresh review.

## Verify the result

Download the stage's kernel bundle and the source ZIP at the commit in [sukisu.json](../config/sukisu.json). The local review needs Python 3.14, GitHub CLI, OpenSSL and LZ4. Set `KERNEL_COMMIT` to the full repository commit of the kernel run. For an eligible [platform-only update](updates.md#3-decide-whether-to-rebuild), add `--allow-platform-update`.

The following POSIX shell example uses the numeric stage ID in `BUILD_ID`. Run it from a clean checkout. Use a fresh download directory.

```sh
KERNEL_COMMIT=$(gh run view "$BUILD_ID" --json headSha --jq .headSha)
ATTEMPT=$(gh run view "$BUILD_ID" --json attempt --jq .attempt)
NOVA_COMMIT=$(python3 -c 'import json; print(json.load(open("config/sukisu.json"))["commit"])')
gh run download "$BUILD_ID" --name "kodiak-sukisu-release-$BUILD_ID-$ATTEMPT" --dir bundle
curl -fL "https://codeload.github.com/SukiSU-Nova/SukiSU-Nova/zip/$NOVA_COMMIT" -o nova-source.zip
python3 -B scripts/review_sukisu.py bundle --release \
  --source-zip nova-source.zip --commit "$KERNEL_COMMIT"
```

The archive contains the compiled sources, configuration, integration changes, device files and signed drivers. A kernel archive cannot be installed through Custota. Continue with [OTA verification](sukisu-ota.md) and [owner signing](owner-signing.md), using `release` throughout. Never install a test package or use a Manager flashing option on the locked device.
