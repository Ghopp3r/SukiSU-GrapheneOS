# When a check stops

[Home](../README.md) · [Source selection](sources.md) · [Updates](updates.md)

Start with the first failed step. Save the **public run URL**, job name, commit and a short error excerpt. Never attach credentials, private signing files or full device logs.

| Message or stage | What to check |
| --- | --- |
| Preflight ID rejected | Use the numeric run ID from the Preflight summary on the current main commit. A job ID, run number or update check will not work. |
| Stage waiting for approval | Inspect the uploaded receipt first. Choose `approve` with the same profile and the waiting stage ID. An expired review needs a fresh stage. |
| No kernel in approval job | The waiting stage owns the kernel and attestation. Use its run ID. |
| Stable changed during review | Run Check for updates again. Keep the kernel, OTA and integration pins from one report. |
| Earlier kernel rejected | Compare the signed prebuilt, image, common and Pixel revisions and dependency manifest. Rebuild if any differ or the artifact expired. |
| Not enough space or RAM | Check the runner summary. The workflow requires a public GitHub-hosted x64 Ubuntu VM with enough actual free space. |
| Signer list or tag rejected | Stop and authenticate the release using the official GrapheneOS documentation. |
| Source revision unavailable | Look up the exact commit and compare it with the signed prebuilt SCM metadata. Do not substitute branch HEAD. |
| Dependency transfer failed | Identify the failing repository and check whether the exact object is still available. Network transfers have bounded retries. |
| Kleaf analysis failed | Inspect the earliest Bazel message. Check the target, linked inputs, remote paths and resolved manifest. |
| Compile step failed | Inspect the first compiler error and resource usage. Do not weaken kernel options to get a green job. |
| Module inventory or signature mismatch | Reject the bundle. Compare the release, source versions, load lists and certificate. |
| Provenance failed | Treat the artifact as unverified. Check the attestation job and repository permissions. |
| Pilot proof rejected | Use one local transfer identity for the pilot and final run. Keep both sessions on the same packaging commit. |
| Device trust mismatch | Check the selected USB serial and recorded signing fingerprints. Stop before replacing any local update files. |
| Custota says up to date | Check the selected directory, manifest names and running vbmeta digest. Avoid forced reinstall while automatic installation is enabled. |

Builds never fall back to a desktop runner. A failed workflow requires review and a new manual decision.
