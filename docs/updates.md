# Review an update

[Home](../README.md) · [Source selection](sources.md) · [Troubleshooting](troubleshooting.md)

The update workflow reads the public [kodiak stable channel](https://releases.grapheneos.org/kodiak-stable). It does not edit the repository or start a build.

## Find a candidate

1. Run [Check for updates](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/workflows/updates.yml) on `main`.
2. Review the signed release and the proposed changes in the job summary. If the profile already matches stable, there is nothing to update.
3. Download the proposed `kodiak.json`. Compare it with [the current lock](../config/kodiak.json). Review the [upstream release notes](https://grapheneos.org/releases) and each changed commit.

## Review before merging

- [ ] The release is for `kodiak` and uses the expected `spacecraft` kernel family.
- [ ] The platform and prebuilt tags verify, and the platform points to that prebuilt.
- [ ] The new source revisions explain the Linux banner and all module SCM IDs.
- [ ] Any common-kernel override, driver count or manifest change has been explained.
- [ ] No protection was dropped to make a check pass.
- [ ] The README reports the correct baseline. Keep historical details in the source notes.
- [ ] A maintainer reviewed the diff and the current runner requirements.

Commit the reviewed lock and documentation together. Run [Preflight](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/workflows/preflight.yml) on the new `main` commit before selecting [Build baseline](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/workflows/baseline.yml). A result from a previous commit is rejected.

If you plan to rehearse the full OTA, review [the separate public OTA pins](../config/ota.json) in the same change. The [OTA workflow](ota.md) requires a matching release. It only accepts a clean, attested baseline and never publishes firmware.

## When upstream changes its signing keys

Follow the [official verification procedure](https://grapheneos.org/build) and independently authenticate the new signer list. Review the change to `config/trust.json` separately. Never accept a new digest solely because a download supplied it.

A new kernel line, an unknown manifest remote or a different device family requires a code review. The workflow deliberately stops on unexpected inputs.
