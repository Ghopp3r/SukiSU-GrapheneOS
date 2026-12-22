# Nova startup argument reader for GrapheneOS 2026121600

[Home](../README.md) · [Hardware baseline](diagnostic.md) · [Candidate patch](../config/nova-argv.patch) · [Source hashes](../config/argv.json)

The `argv` profile combines a startup compatibility fix with diagnostic counters. It keeps the release Manager and the previously reviewed driver policy. The original and diagnostic profiles remain available for comparison.

## Hardware result

On 2026-12-22, a Pixel 11 Pro XL running GrapheneOS `2026121600` booted the owner-signed `argv` update. The original Nova Manager (35000) displayed **Working**. The tester confirmed root in one app and then disabled its access. This result covers one device, one release and this instrumented profile without SUSFS or KPM.

| Check | Result |
| --- | --- |
| Build | [Kernel 50914067722](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/runs/50914067722) and [owner OTA 51044414493](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/runs/51044414493) at [81898e6](https://github.com/Ghopp3r/SukiSU-GrapheneOS/commit/81898e6f81032c26b0f51c05165f3a336f337082) |
| Installation | Custota 6.13, all 38 target hashes matched, no wipe scheduled, global snapshot merge and cleanup succeeded |
| Boot | Locked bootloader, matching owner AVB identity, OTA certificate and signed vbmeta, SELinux and verity enforcing |
| Startup | The first sample showed one successful tagged argument read, no copy failures and one event each for ZYGOTE_OK, POST_FS and WATCH_OK |
| Manager discovery | The second sample recorded APK_ACCEPT and MANAGER_SET |
| Cold launch | MANAGER_MATCH, MANAGER_FD_OK and INFO_MANAGER increased by one. All three information requests received replies. No descriptor or response failures appeared. |

The previous seccomp and missing-descriptor messages were absent. The combined fix preserved filename tags and allowed normal bounded reads. The task fault counters did not increase during the successful argument read. This test cannot isolate which change restored the initial match. No per-app compatibility exception was needed.

Both kernels use the same release string. Check the kernel run and signed image identity before interpreting the [diagnostic history](diagnostic.md#read-the-markers).

## Evidence from the diagnostic boot

The first diagnostic kernel booted on slot A and completed the Custota snapshot merge. The owner AVB identity and OTA certificate matched. Ten complete counter samples bracketed a cold start of Manager.

| Stage | Count | Interpretation |
| --- | ---: | --- |
| Driver initialization and second-stage init match | 1 each | Nova reached its built-in entry point and recognized init |
| app_process candidates | 76 | The executable path matched the prefix. These include later application launches. |
| Argument count, missing argument or pointer failures | 0 | The vector lookup reached the string copy |
| Argument copy failures | 76 | No argument string was available for comparison |
| Successful Zygote match and Nova post-fs event | 0 each | This startup path did not complete |
| Package watch, APK check and Manager descriptor installation | 0 each | Those stages were not reached |

Android's Zygote services were running. The failure was in Nova's observation of startup. The userspace seccomp messages came later. No issued driver descriptor was observed, so changing its inheritance cannot explain this first failure.

## Why a valid string can fail

The [pinned Nova code](https://github.com/SukiSU-Nova/SukiSU-Nova/blob/1439545f12bffe0263690ba862139b70ee5f20cf/kernel/runtime/ksud_integration.c#L128) retrieves a pointer from the argument vector, then attempts a no-fault copy of the pointed-to string. Those are separate memory accesses. In [the exact common kernel](https://github.com/GrapheneOS/kernel_common-6.18/blob/be612a641401652253d2c5eb9298b494201c18a0/mm/maccess.c#L183), a positive buffer size and a nonpositive return here imply a copy fault. The wrapper disables page fault handling during the copy. Even an empty string would return one.

Linux [can defer page-table population after fork](https://github.com/GrapheneOS/kernel_common-6.18/blob/be612a641401652253d2c5eb9298b494201c18a0/mm/memory.c#L1504). The normal [exec argument copy](https://github.com/GrapheneOS/kernel_common-6.18/blob/be612a641401652253d2c5eb9298b494201c18a0/fs/exec.c#L460) permits faults. [GrapheneOS Java process spawning](https://github.com/GrapheneOS/platform_frameworks_base/blob/7bd69b2386513c122654246ce47ee84a3b73f0c0/core/jni/com_android_internal_os_Zygote.cpp#L3375) uses separate executable and argument literals. In the shipped ARM64 libandroid_runtime.so, their file offsets are 678781 and 553317, on different 4 KiB pages in the same read-only ELF segment.

A Linux 6.18.33 WSL2 test privately mapped this library read-only, touched both strings in the parent, forked, read the executable name and checked whether the argument page was present in the child. It was absent in 30 of 30 trials. A normal read then returned the exact argument every time. In a same-page control the argument page was already present after the path read in 30 of 30 trials. This demonstrates a mechanism on the host. The first Pixel counters did not record page residency, and the initial [Android service launch](https://github.com/GrapheneOS/platform_system_core/blob/d60ff1510b60750246f34d384f7bf184a3fcb34f/init/service.cpp#L117) uses dynamically expanded arguments. The host result cannot identify the cause of every on-device failure.

## GrapheneOS settings

[Extended virtual address space](https://github.com/GrapheneOS/platform_frameworks_base/blob/7bd69b2386513c122654246ce47ee84a3b73f0c0/core/java/android/ext/settings/app/AswUseExtendedVaSpace.java) is required by hardened_malloc. The optional 39-bit setting for the new process takes effect [during ELF loading](https://github.com/GrapheneOS/kernel_common-6.18/blob/be612a641401652253d2c5eb9298b494201c18a0/fs/binfmt_elf.c#L1016), after this reader examines the caller's arguments. App-specific compatibility changes cannot repair a missed boot event. The per-app Secure app spawning experiment did not restore access and was reverted.

[ARM64 user access](https://github.com/GrapheneOS/kernel_common-6.18/blob/be612a641401652253d2c5eb9298b494201c18a0/arch/arm64/include/asm/uaccess.h#L38) handles tagged-address rules. Manually dropping the filename tag before a checked copy can lose relevant MTE information. This is a separate concern from the argument copy. The original counters could not identify which filename failures involved tags. The candidate keeps tags intact and leaves the kernel's address validation in charge. No GrapheneOS setting needs to be changed for this test.

## Candidate and acceptance

The optional patch applies after the pinned diagnostic patch. Only the startup reader and two counter definitions differ from that reference. It uses normal bounded copies in the sleepable built-in syscall path. Empty arguments, truncation and failed copies cannot produce a match. The expected arguments remain unchanged. No extra root grant, descriptor inheritance, SELinux, seccomp, signing or Manager-identity change is included.

Select `argv` throughout kernel preflight and build. The preflight also runs a hosted C contract test on the exact patched helper functions with simulated kernel operations. The test covers both startup arguments, inaccessible memory, truncation, a non-matching suffix, tagged input, minor and major fault accounting and non-sleepable contexts. The actual ARM64 kernel build is a separate check.

Verify the resulting archive with `scripts/review_sukisu.py --argv` and the reviewed source ZIP and commit. If preparing firmware, use the same profile for [OTA verification](sukisu-ota.md) and the [signing pilot and owner session](owner-signing.md). Keep older artifacts separate.

Version 2 of the diagnostic format retains all 66 original counters and adds 12. Read it with [the same parser](../scripts/diagnose_nova.py). The parser rejects mixed versions and incomplete samples. The diagnostic records no raw addresses or argument data.

| Counters | What to check |
| --- | --- |
| CONTEXT_SKIP | Should remain zero for ordinary startup calls |
| PATH_TAGGED, PATH_TAG_OK, PATH_TRUNC | Whether tagged paths were read and whether long paths were rejected |
| APP_TAGGED, APP_EFAULT, APP_EMPTY, APP_TRUNC, APP_MISMATCH | Distinguish inaccessible arguments from valid nonmatches |
| APP_MINOR, APP_MAJOR, APP_MATCH_PAGED | A successful read or exact match coincided with a task fault counter change during the copy |

Require a fresh boot with the expected signed vbmeta and global merge completion. Compare complete pre-launch and post-launch samples within that boot. Verify ZYGOTE_OK, POST_FS and WATCH_OK first, then Manager recognition, MANAGER_FD_OK, INFO_MANAGER and INFO_SENT. Check the Manager UI separately. A successful read alone proves neither working root nor any subsequent stage.
