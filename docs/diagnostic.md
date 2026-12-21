# Nova diagnostic kernel

[Home](../README.md) · [Pinned patch](../config/nova-diagnostic.patch) · [Expected hashes](../config/diagnostic.json)

Use **SukiSU build** on main with **variant = diagnostic** and a blank check ID. Review the receipt, source hashes and generated configuration. Use that inspection ID with the same commit and variant to compile on GitHub Actions. The default original profile remains separate.

The patch adds 66 numeric counters to the reviewed Nova source. No new device node, debug shell, signing identity or policy exception is required. It keeps the original descriptor flags, signature checks, feature selection and Manager APK. The diagnostic source inventory covers eleven edited C files and one new header. CI checks every resulting hash and reverses the patch on a staging copy to verify the original bytes. The artifact includes the exact compiled sources and diagnostic patch.

The diagnostic kernel archive is not an OTA. Its profile and file name keep it out of the original release workflow. Owner keys are not inputs. A future installation requires an explicitly reviewed diagnostic OTA signed with the existing owner identity.

## Read the markers

The diagnostic image records aggregate counts and the sequence number of the most recent occurrence. A deferrable worker emits a first sample after about 10 seconds and up to 119 more at 30-second intervals. Idle periods can delay samples. No new marker contains app names, paths, arguments, process identifiers, addresses or keys.

After a diagnostic boot, capture a baseline before opening Manager and a second report after opening it and waiting for another sample. Keep Android bug reports private. Run `python3 -B scripts/diagnose_nova.py /private/bugreport.zip` on each. The parser also accepts a binary pipe via `-`. It restricts input to the kernel section and returns only the latest complete, internally consistent sample. Compare counts within one boot. A missing sample is inconclusive.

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
