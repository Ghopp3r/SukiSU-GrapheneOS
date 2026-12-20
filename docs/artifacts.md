# Inspect a kernel bundle

[Repository](https://github.com/Ghopp3r/SukiSU-GrapheneOS) · [Source selection](https://github.com/Ghopp3r/SukiSU-GrapheneOS/blob/main/docs/sources.md) · [Security](https://github.com/Ghopp3r/SukiSU-GrapheneOS/blob/main/SECURITY.md)

**Research artifact only.** A successful build has not been tested on hardware. The bundle is not a boot image, a factory image or an OTA. Do not select it in a root manager, Custota or fastboot.

## Compare on GitHub

Open [Compare a build](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/workflows/compare.yml) and enter the numeric ID of the completed **Build baseline** run. The artifact must still be available and its source profile must match the one in the repository. This action verifies provenance and checksums, then compares the output with the signed release. It does not execute any downloaded binaries.

The summary lists how many unwrapped module payloads matched and how many differed only in BTF section data. Review the latter in `comparison.json`. Changes outside the expected kernel fields or module section data stop the comparison. A successful comparison does not imply hardware compatibility.

## Download and verify

Open a successful [Build baseline run](https://github.com/Ghopp3r/SukiSU-GrapheneOS/actions/workflows/baseline.yml). Check that its **provenance** job passed. Download and unzip the Actions artifact into an empty directory.

### Windows, macOS or Linux

From your reviewed checkout of this repository, use Python 3.14 with Zstandard support and an authenticated GitHub CLI. Copy the full 40-character commit you reviewed and the path of the unzipped directory.

```powershell
python -B scripts/review.py "path/to/artifact" --commit "full-reviewed-commit"
```

The verifier requires a GitHub-hosted run of the baseline workflow on `main` for that specific commit. It also checks the outer checksum, the file allowlist, every inner checksum and the driver counts. It never writes the contents of the tar archive to disk.

### Manual inspection on Linux

With GitHub CLI and Linux tools, run the following in the unzipped directory. These commands only verify and list files.

```sh
sha256sum --check SHA256SUMS
gh attestation verify ./*.tar.zst --repo Ghopp3r/SukiSU-GrapheneOS \
  --signer-workflow Ghopp3r/SukiSU-GrapheneOS/.github/workflows/baseline.yml
tar --zstd -tf ./*.tar.zst
```

Check the attested commit against the one you reviewed. Compare the archive digest with the run summary. The inner `SHA256SUMS` covers each individual file in the tar archive.

## Contents

| File | Meaning |
| --- | --- |
| `build.json` | Run ID, Git commit, image digests, module count and public certificate digest |
| `kodiak.json` and `sources.xml` | Pinned input profile and effective dependency revisions |
| `Image.lz4` and `kernel.config` | Compressed kernel and its embedded configuration |
| `modules/` | Individual driver files after the upstream signing step |
| `module-signer.x509` | Public certificate for the modules, also present in the kernel |
| `*.dtb`, `dtbo.img` and load lists | Device-tree data and module loading information |

The upstream build signs the flat modules after generating several intermediate images. Those intermediate images are excluded. The build service never receives an owner's AVB key, OTA key, passphrase or device identity.

An attestation establishes build provenance. It does not establish that the source is safe, that the phone will boot or that an upgrade will preserve data.
