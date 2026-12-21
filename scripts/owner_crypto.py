# SPDX-License-Identifier: GPL-2.0-only
"""Local signing through installed OpenSSL and the original Custota tool. No OTA assembly."""

import os
import subprocess
import tempfile
from pathlib import Path

from common import require, sha
from owner_protocol import SIGNATURE_BYTES, check_request, encoded, public_trust


def openssl(config, args, password=None):
    result = subprocess.run([config["openssl"], *map(str, args)], capture_output=True,
                            input=None if password is None else password + b"\n", timeout=120)
    require(result.returncode == 0, "OpenSSL operation failed; no private output is logged")
    return result.stdout


def trust_files(config, folder):
    folder.mkdir(exist_ok=True)
    pkmd = Path(config["avb_public"])
    certificate = Path(config["ota_certificate"])
    require(pkmd.is_file() and certificate.is_file(), "Missing existing public identity")
    if config.get("mode") == "owner":
        require(sha(pkmd) == config["expected_avb_public_sha256"]
                and sha(certificate) == config["expected_ota_certificate_sha256"],
                "The recorded owner public identity changed")
    avb = folder / "avb.pem"
    require(not avb.exists(), "Public export already exists")
    subprocess.run([config["avbroot"], "key", "decode-avb", "-k", str(pkmd), "-o", str(avb)],
                   check=True, capture_output=True, timeout=30)
    (folder / "avb.pkmd").write_bytes(pkmd.read_bytes())
    (folder / "ota.crt").write_bytes(certificate.read_bytes())
    public_ota = openssl(config, ["x509", "-in", certificate, "-pubkey", "-noout"])
    (folder / "ota.pem").write_bytes(public_ota)
    trust = {name: encoded((folder / name).read_bytes())
             for name in ("avb.pem", "avb.pkmd", "ota.pem", "ota.crt")}
    public_trust(trust)
    return trust


def unlock_check(config, trust, password):
    public = public_trust(trust)
    for role in ("avb", "ota"):
        private = Path(config[role + "_private"])
        with private.open("rb") as source:
            header = b"-----BEGIN " + b"ENCRYPTED PRIVATE KEY-----"
            require(source.readline(80).strip() == header,
                    "Keep the owner private keys encrypted at rest")
        args = ["pkey", "-in", private, "-passin", "stdin", "-pubout"]
        exported = openssl(config, args, password)
        require(exported == public[role + ".pem"], "Private key differs from the existing identity")


def sign(config, item, ctx, trust, password, workspace):
    data = check_request(item, ctx, trust)
    role = item["role"]
    with tempfile.TemporaryDirectory(dir=workspace) as directory:
        folder = Path(directory)
        message, signature, key = folder / "message", folder / "signature", folder / "public.pem"
        message.write_bytes(data)
        key.write_bytes(public_trust(trust)[role + ".pem"])
        options = ["-rawin"] if role == "avb" else ["-pkeyopt", "digest:sha256"]
        result = openssl(config, ["pkeyutl", "-sign", "-inkey", config[role + "_private"],
                                  "-passin", "stdin", "-in", message, *options], password)
        require(len(result) == SIGNATURE_BYTES[role], "Unexpected signature length")
        signature.write_bytes(result)
        openssl(config, ["pkeyutl", "-verify", "-pubin", "-inkey", key, "-in", message,
                         "-sigfile", signature, *options])
        return {"request_id": item["id"], "context": ctx, "kind": "signature",
                "signature": encoded(result)}


def linux_path(path):
    resolved = Path(path).resolve()
    if os.name != "nt":
        return str(resolved)
    require(len(resolved.drive) == 2 and resolved.drive[1] == ":", "Use a local Windows drive")
    return "/mnt/" + resolved.drive[0].lower() + resolved.as_posix()[2:]


def custota_signature(config, ota, password, workspace):
    # Custota 6.13 has no external-helper option. Its original tool only reads the completed
    # OTA and creates a metadata signature here; all firmware assembly occurred on Actions.
    subprocess.run([config["avbroot"], "ota", "verify", "-i", str(ota),
                    "--public-key-avb", config["avb_public"],
                    "--cert-ota", config["ota_certificate"]], check=True, timeout=1200)
    output = Path(str(ota) + ".csig")
    require(not output.exists(), "Refusing to overwrite Custota metadata")
    temp = workspace / "custota-temp"
    temp.mkdir(exist_ok=True)
    arguments = [
        config["custota_tool"], "gen-csig", "-i", linux_path(ota), "-o", linux_path(output),
        "-k", linux_path(config["ota_private"]), "-c", linux_path(config["ota_certificate"]),
        "--passphrase-file", "/dev/stdin",
    ]
    if os.name == "nt":
        args = ["wsl.exe", "-d", "Ubuntu", "--", "env", "TMPDIR=" + linux_path(temp), *arguments]
        environment = None
    else:
        args = arguments
        environment = {**os.environ, "TMPDIR": str(temp)}
    result = subprocess.run(args, input=password + b"\n", env=environment,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=1200)
    require(result.returncode == 0 and output.is_file(),
            "Custota metadata signing failed; private arguments are not logged")
    return output.read_bytes()
