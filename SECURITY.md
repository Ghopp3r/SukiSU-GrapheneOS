# Security and privacy

[Home](README.md) · [Update guide](docs/updates.md)

Root changes the security model of GrapheneOS. A locked bootloader authenticates the installed image against the enrolled key. It cannot guarantee that the image or an app receiving root is safe.

- **Keep private** the signing keys, passphrases, delivery identity, local configuration, phone identifiers, backups and logs. Review the staged diff before pushing. Never use GitHub secrets for private signing material.
- **Treat GitHub as public.** Public keys, signature messages, checksums, filenames, logs and workflow metadata can be visible. The current workflow encrypts the five output files with [age](https://github.com/FiloSottile/age) before uploading. Transfer artifacts have a one-day retention setting. Deletion cannot recall a previous download.
- **Review before signing.** Workflows run on demand with pinned actions. The local signer checks the commit, session, recipient, signature type and request limits. It still relies on the reviewed packaging code and hosted runner for the content being signed.
- **Verify before installing.** The receiver checks the encrypted and original files against [GitHub attestations](https://github.com/actions/attest), the OTA and AVB signatures, and Custota metadata. Never bypass a changed trust anchor, rollback warning or failed signature.

For sensitive concerns, use private security reporting when available. Keep secrets and personal logs out of public issues.
