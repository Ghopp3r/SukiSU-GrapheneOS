# Nova diagnostic kernel

[Home](../README.md) · [Pinned patch](../config/nova-diagnostic.patch) · [Expected hashes](../config/diagnostic.json)

## Verified build for 2026121600

The [preflight](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/runs/50874662494) and [kernel and provenance jobs](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/runs/50876555936) passed on [e0c26d6](https://github.com/Ghopp3r/SukiSU-GrapheneOS/commit/e0c26d6fcef7f8dcf3a9f1ed0a307094d80ece56). The [artifact](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/runs/50876555936/artifacts/17476403123) contains the diagnostic kernel and matching modules. The subsequent [signed OTA](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/runs/50898718018) booted on slot A with the existing keys and completed snapshot merge. [The hardware findings](argv.md) localize the first failure to reading a startup argument.

| Downloaded object | SHA-256 |
| --- | --- |
| Inner kernel archive | `c7af0e7b0b7304d0e8b24331fbbf5be3adae185f73b716d3b1389b30d14ce88e` |
| Image.lz4 | `9dce8d16801a9db66811f8074bbf3575440f3777ae7bc9a1b321dcc8f9dcacb7` |

Independent review verified provenance, 1,042 upstream entries, the exact diagnostic delta and 403 module signatures. All 66 event names occur in the kernel. The 6,890 configuration settings and 11 board and driver configuration files match the [original Nova build](sukisu-2026121600.md). Both builds have the same Linux release string, so use the image hash and signed OTA identity to distinguish them. Keep each kernel paired with its own modules.

## Reproduce the build

Use **SukiSU build** on main with **variant = diagnostic** and a blank check ID. Review the receipt, source hashes and generated configuration. Use that inspection ID with the same commit and variant to compile on GitHub Actions. The default original profile remains separate.

The patch adds 66 numeric counters to the reviewed Nova source. No new device node, debug shell, signing identity or policy exception is required. It keeps the original descriptor flags, signature checks, feature selection and Manager APK. The diagnostic source inventory covers eleven edited C files and one new header. CI checks every resulting hash and reverses the patch on a staging copy to verify the original bytes. The artifact includes the exact compiled sources and diagnostic patch.

## Prepare a diagnostic OTA

Select **diagnostic** in **SukiSU OTA compatibility** for both the input inspection and the rehearsal. Supply the verified kernel run and review the image and module certificate hashes in both reports. The original profile remains the default and rejects diagnostic archives.

For [owner signing](owner-signing.md), set `variant` to `diagnostic` in both local session configurations. Use the same commit, kernel run and archive digest for the rehearsal, external signing pilot and owner session. The OTA file name includes the diagnostic kernel run ID. Keep its ZIP, matching signature and manifest in their own Custota directory. Verify the new vbmeta after boot before interpreting counters.

## Read the markers

The diagnostic image records aggregate counts and the sequence number of the most recent occurrence. A deferrable worker emits a first sample after about 10 seconds and up to 119 more at 30-second intervals. Idle periods can delay samples. No new marker contains app names, paths, arguments, process identifiers, addresses or keys.

Keep bug reports private. The parser reads numeric markers from the kernel section in memory. It also accepts a binary pipe via `-`. The default command returns the latest complete sample.

For a quick check, let the kernel record startup, open Manager, wait for the next sample and capture one report. Read the history with

```sh
python3 -B scripts/diagnose_nova.py --history /private/bugreport.zip
```

History lists complete samples in order. It requires at least two samples and rejects mixed formats and inconsistent counter changes. Look for an early sample before Manager communication, followed by a descriptor handoff and a response. Check the Manager screen separately. The [successful argv test](argv.md#hardware-result) retained all six baseline samples in the later report.

If the log rotated, a stage is missing or precise attribution matters, use separate captures before and after the launch. Verify both belong to the same boot. A gap in sample numbers means the missing interval is unknown. A single report cannot establish the exact time of an app launch. Check the signed boot identity and global snapshot merge independently.

| Stage | Counters to compare |
| --- | --- |
| Initialization | START, CRED_FAIL, INODE_FAIL, BUILTIN_READY, TRACE_OK/FAIL and PROBE_OK/FAIL |
| Early Android startup | PATH_READ/FAULT, INIT_SEEN and APP_SEEN, then COUNT, SHORT, PTR, COPY or READ for each argument path. INIT_OK and ZYGOTE_OK mark successful matches. APP_SEEN includes other app_process launches. |
| Package discovery | POST_FS, GROUP_FAIL, WATCH_OK/FAIL, LIST_CHANGE, DEFER_FAIL and RESCAN. BOOT_COMPLETE records the Nova event only. |
| Package lookup | LIST_OPEN_FAIL, LIST_READ_FAIL, LIST_EMPTY, LIST_PARSE_FAIL, PACKAGE_FOUND, APK_SEARCH, DIR_FAIL, CACHED_SKIP and UID_SKIP |
| Manager identity | APK_OPEN_FAIL, V2_FOUND, CERT_SIZE_OK, HASH_READY/FAIL, APK_ACCEPT/REJECT and MANAGER_SET |
| Driver connection | UID_EVENT, MANAGER_MATCH, MANAGER_FD_OK/FAIL, FD_CREATED, FD_ALLOC_FAIL, FD_FILE_FAIL, FALLBACK and RELEASE_IN_EXEC/OTHER |
| Response | INFO, LEGACY, INFO_MANAGER, INFO_FAULT, INFO_SENT, DENIED and UNKNOWN |

A successful Manager descriptor allocation and no information request narrow the failure to the handoff or client lookup. A missing package match points earlier. Release counters record the final file release, which can be deferred or shared. They cannot prove close-on-exec by themselves. The counters are cumulative and some are shared by several callers. Pair them with the Manager status and timestamps. No counter changes the decision it observes.
