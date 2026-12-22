# Sign an owner OTA

[Home](../README.md) · [Rehearsal](sukisu-ota.md) · [Local delivery](custota.md) · [Security](../SECURITY.md)

Use this after a successful **release** rehearsal. GitHub Actions assembles the firmware. A local terminal checks and signs requests using the existing owner keys. Nothing here operates the bootloader.

## Set up once

Use Python 3.14, GitHub CLI authenticated as the repository owner, Git, OpenSSL with ML-DSA-65 support, the reviewed avbroot and Custota tools, and LZ4 for kernel review. On Windows, the Custota tool runs in the Ubuntu WSL distribution. Keep the local checkout clean and use a private directory outside the repository. Protect it with local account permissions and disk encryption.

Create a private `identity.json` with these nine fields. Use absolute paths. On Windows use forward slashes in JSON, except for `custota_tool`, which uses the Linux path inside WSL.

| Field | Value |
| --- | --- |
| `avbroot`, `openssl`, `custota_tool` | Verified executable paths |
| `avb_private`, `ota_private` | Paths to the two existing encrypted signing keys |
| `avb_public`, `ota_certificate` | Paths to the enrolled AVB public metadata and the existing OTA certificate |
| `expected_avb_public_sha256`, `expected_ota_certificate_sha256` | SHA-256 fingerprints from a trusted record of the installed system |

The file contains paths and public fingerprints. Never store the signing passphrase in it. Never replace the enrolled keys to make a check pass.

## Prepare a fresh session

Run these commands from the repository. Replace the example paths and `REHEARSAL_ID`. Windows users can use `python` in place of `python3`.

```sh
python3 -B scripts/prepare_signing.py --identity /private/identity.json --kernel /private/kernel.tar.zst --rehearsal REHEARSAL_ID --output /private/session
```

The helper checks the rehearsal, kernel digest, release pins and both owner fingerprints. It creates a separate **disposable** identity for the pilot and a local [age](https://github.com/FiloSottile/age/releases/tag/v1.4.0) identity for receiving encrypted artifacts. Neither changes the phone's signing trust. Keep `transport/delivery.agekey` private until the download is verified.

## Run the pilot

```sh
python3 -B scripts/owner_signer.py --config /private/session/pilot.json --fixture-pass-file /private/session/fixture/fixture.pass
```

The helper dispatches **Owner OTA** and handles its response jobs. Keep the terminal open. Wait for the linked Actions run to finish, even if the terminal has returned. Review the verification report. The pilot exports a test report and an encrypted copy to check the delivery path. It exports no test firmware.

## Sign the release

```sh
python3 -B scripts/owner_signer.py --config /private/session/owner.json
```

The signer finds the pilot ID locally, verifies its report and decrypts the test copy before asking for the owner passphrase. Enter it only at the hidden terminal prompt. The signer checks the existing public identities and returns a bounded set of signatures for one run. The pilot password option is rejected in owner mode.

Wait for both **package** and **provenance** to pass. Download promptly. The transfer artifacts have a one-day retention setting. Keep `main` unchanged until the download is verified.

## Receive and verify

```sh
python3 -B scripts/receive_ota.py --config /private/session/owner.json --output /private/result
```

Use a new private output directory. The receiver verifies the outer artifact and the GitHub attestations for all five encrypted files and all five decrypted originals. It checks the signed OTA, AVB identity, rollback policy, payload, Custota manifest, certificate and all seven signed byte ranges. Only then does it create `/private/result/Custota` with the three delivery files. Back up the result and verification report privately.

[Continue to local installation](custota.md). No signing command copies files to a phone.

## If a check fails

If only the download was interrupted, repeat the receiver command with the same private directory. It resumes the matching artifact and checks its complete SHA-256 digest. If verification fails, keep that directory separate and investigate.

For a signing failure, read the local session's `status.json` and the failed Actions step. Never paste an owner key or password into GitHub or chat. A new signing attempt needs a fresh session. The previously verified kernel can still be used while its inputs and artifact remain valid.

[External signing interface](https://github.com/chenxiaolong/avbroot/blob/v3.41.1/README.md#signing-with-an-external-program) · [Custota format](https://github.com/chenxiaolong/Custota/blob/v6.13/custota-tool/src/main.rs) · [GitHub attestations](https://github.com/actions/attest)
