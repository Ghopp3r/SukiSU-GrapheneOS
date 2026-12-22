# Prepare an owner-signed Nova OTA

[Home](../README.md) · [Verified Nova input](sukisu-2026121600.md) · [Security model](../SECURITY.md)

The [2026121600 owner package](owner-2026121600.md) passed the full workflow and independent post-download verification. Its report identifies the exact source commit and package hashes.

The **Owner OTA** workflow assembles the firmware on GitHub Actions from an already verified Nova kernel. Private AVB and OTA keys stay on the owner's PC. The local signer asks for their existing passphrase in an interactive terminal, checks both private keys against the recorded public identity, and serves only one reviewed workflow run.

The input must be the existing GrapheneOS signing identity. Generating or enrolling a different owner key is outside this process. No phone command is part of either workflow or the local signer.

## Where work happens

| Location | Work |
| --- | --- |
| GitHub Actions | Authenticate the kernel and earlier rehearsal, verify the official OTA, assemble the new firmware, check every partition and module, verify the final package and attest its origin |
| Owner's terminal | Unlock the existing keys and provide AVB, OTA and CMS signatures through installed OpenSSL; the original Custota tool verifies the signed metadata |
| GitHub artifacts | Carry public requests, signatures and the completed package. They never contain private keys or passphrases. |

The local process does not compile a kernel, repack partitions or assemble an OTA. Actions prepares Custota v2's JSON from the verified ZIP ranges and vbmeta digest. The PC receives only that small JSON and signs it as standard CMS SignedData. Unmodified Custota 6.13 verifies the CMS signature on both sides, and Actions checks all byte ranges again. Downloading the full OTA is not needed to complete signing.

## Run a disposable pilot first

Use a separately generated test identity and `mode: "test"`. The local signer and the full Actions packaging path must pass before owner mode can be selected. The successful pilot must use the same repository commit and Nova archive. Keep that commit unchanged until the owner run finishes.

The test package stays on the runner. The final test artifact contains only `verification.json`.

## Start the owner run

Keep a session configuration outside this public repository. It contains local file paths and public identities, never a passphrase or private key bytes. Review the following fields before starting:

| Field | Meaning |
| --- | --- |
| `commit` | Exact reviewed repository commit, also present on `main` |
| `build_id`, `bundle_sha256` | Previously verified Nova kernel run and archive checksum |
| `rehearsal_id` | Successful full Nova OTA/Custota rehearsal |
| `pilot_id` | Successful external-signing pilot on this commit |
| `mode` | `owner` for the real package |
| `variant` | `original` by default, `diagnostic` for the [instrumented kernel](diagnostic.md) or `argv` for the [argument reader candidate](argv.md). Both signing sessions and the rehearsal must match. |
| `nonce` | A new random 32-character hexadecimal session identifier |
| `work_directory` | A new directory outside the public checkout for public requests and results |
| `avb_private`, `ota_private` | Existing encrypted private key paths |
| `avb_public`, `ota_certificate` | Existing AVB public key metadata and OTA certificate paths |
| `expected_avb_public_sha256`, `expected_ota_certificate_sha256` | Public identities independently checked against the existing owner-signed firmware |
| `openssl`, `avbroot`, `custota_tool` | Verified local tools; on Windows, `custota_tool` is its installed Ubuntu/WSL path |

Run in an interactive terminal using Python 3.14 or later, with GitHub CLI authenticated as the repository owner:

```sh
python -B scripts/owner_signer.py --config /private/session-config.json
```

Enter the passphrase only in that terminal's hidden prompt. It is passed to local signing tools through standard input. It is not written to a file, placed in a command argument, sent to Actions or saved as a repository secret.

The program dispatches **Owner OTA**, verifies each public request's run, commit, nonce, key, algorithm and message format, and returns the signature through **Owner signing response**. Those response workflows are protocol steps managed by the signer; their dispatch inputs do not need to be filled in by hand. The signing session is bounded and ends after the Custota response.

The public session folder records progress in `status.json`. If it stops, review the first failed step before starting another session. The same compiled Nova archive is reused; this process never recompiles it.

## Accept the final package

Require the packaging and provenance jobs to pass. The **owner-result** artifact contains the owner-signed OTA ZIP, matching `.csig`, `kodiak.json`, `SHA256SUMS` and `verification.json`.

The verification report must identify the intended public AVB and OTA identities, the expected kernel archive, all 403 module signatures and all 386 installed module copies. The final check preserves AVB verification flags, rollback fields, unrelated payload targets and partition file metadata. System and recovery contain the same owner OTA certificate, and all Custota byte ranges are verified.

The [argv hardware result](argv.md#hardware-result) covers a single signed package for GrapheneOS `2026121600`. Verify installation, boot identity, global snapshot merge, Manager communication and app access separately for each new target. This workflow does not flash a device or publish an update feed.

## References

- [avbroot's external signing interface](https://github.com/chenxiaolong/avbroot/blob/v3.41.1/README.md#signing-with-an-external-program)
- [Custota's CMS signing and verification format](https://github.com/chenxiaolong/Custota/blob/v6.13/custota-tool/src/main.rs#L451)
- [Official artifact SDK and immediate artifact availability](https://github.com/actions/toolkit/tree/main/packages/artifact)
- [GitHub Actions credential and workflow guidance](https://docs.github.com/en/actions/reference/security/secure-use)
