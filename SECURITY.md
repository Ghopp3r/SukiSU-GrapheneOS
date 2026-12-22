# Security and privacy

[Home](README.md) · [Verification](docs/release.md) · [Signing](docs/owner-signing.md) · [Local delivery](docs/custota.md)

This is a public, independent kernel project. Root access changes the security model of GrapheneOS. A locked bootloader authenticates the installed image against the enrolled key. It does not evaluate the safety of that image or of an app receiving root.

## Trust boundaries

| Location | May be present | Must stay out |
| --- | --- | --- |
| Public Git and Actions | Pinned sources, public certificates, signature messages, build reports and kernel bundles | Personal identifiers, private keys, passphrases, backups and phone logs |
| Hosted packaging VM | Verified upstream firmware, public owner identities, signatures, transient output and disposable test keys | Private owner signing keys and the private delivery identity |
| Private local workspace | Encrypted signing keys, transfer identity, session files and verified OTA | Public uploads of private configuration or firmware |

Treat commit history, workflow inputs, logs and artifacts as public. GitHub Secret Scanning and the repository audit are additional checks. Review the staged diff and explicit artifact allowlists before pushing.

## Build and update controls

- Manual dispatches on the reviewed main branch use GitHub-hosted Ubuntu runners. Checkout credentials are not persisted. Workflow actions are pinned to commit IDs. No scheduled builds, unattended signing or automatic Git writes are enabled.
- Kernel builds require a reviewed preflight. The optional staged path keeps the verified workspace alive for one explicit, same-commit approval. The kernel job has read-only permissions. A separate job attests its output.
- The release profile permits one pinned Nova source change. Tests reject diagnostic markers, unapproved source changes and unexpected configurations. The bundled module signer certificate belongs to the kernel and its matching drivers.
- Stable discovery verifies signed GrapheneOS tags and the official OTA with the existing trust pins. Review key rotations through the [official instructions](https://grapheneos.org/build) before accepting changes.
- The rehearsal uses ephemeral test identities. The owner workflow requires a successful pilot for the same commit, kernel, rehearsal and delivery recipient. Signing requests include the run, commit, nonce, role, public identity and release. The local signer validates the expected message types and signature limits. It still relies on the reviewed packaging code and the hosted runner for the content being signed.
- The current owner workflow encrypts each completed file with [age](https://github.com/FiloSottile/age) before uploading. The owner keeps the private transfer identity outside Git. The public checksum list covers five encrypted and five original files. The receiver verifies both sets against [GitHub attestations](https://github.com/actions/attest) and checks the owner signatures independently.
- Public signatures, public keys, filenames, hashes and workflow metadata remain observable. Encrypted transfer artifacts use one-day retention. Earlier workflows used temporary unencrypted OTA artifacts. Removing an artifact cannot recall a copy someone already downloaded.
- The workflows do not operate a phone. The optional local USB helper requires an explicit serial and only copies files with `--copy`. A configured Custota automatic install can act on the newly published manifest.

## Local review

```sh
git diff --cached --check
python3 -B scripts/audit.py
python3 -B -m unittest discover -s tests -q
ruff check scripts tests
actionlint
gitleaks git --redact=100 --log-opts="--all --full-history" .
```

The audit checks the staged Git tree and requires all tracked changes to be staged. Inspect Actions logs and artifact inventories separately. Keep scanner results private. A clean scan does not prove that no secret has ever been exposed.

## Reporting a concern

For public build failures, follow the [troubleshooting guide](docs/troubleshooting.md). Use private security reporting when available. Do not post personal logs, credentials or signing material in a public issue.
