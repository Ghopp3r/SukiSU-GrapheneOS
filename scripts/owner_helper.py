#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""avbroot signing helper: exchange public requests, never hold a private key."""

import json
import os
import sys
from pathlib import Path

from common import require, runner_root, write_json
from owner_io import response, upload
from owner_protocol import ALGORITHMS, check_request, check_response, public_trust
from owner_protocol import signature_request


def main():
    runner_root()
    require(len(sys.argv) == 3, "Expected algorithm and public key; no passphrase arguments")
    top = Path(os.environ["OWNER_SIGN_CONTEXT"]).resolve()
    state = json.loads(top.read_bytes())
    ctx, trust = state["context"], state["trust"]
    key = Path(sys.argv[2]).resolve()
    role = next((r for r, algorithm in ALGORITHMS.items()
                 if algorithm == sys.argv[1] and key == top.parent / "trust" / (r + ".pem")), None)
    require(role is not None and key.read_bytes() == public_trust(trust)[role + ".pem"],
            "Unknown public signing identity")
    item = signature_request(ctx, role, sys.stdin.buffer.read(65537), trust)
    check_request(item, ctx, trust)
    folder = top.parent / "sign-requests" / item["id"]
    folder.mkdir(parents=True, exist_ok=True)
    import fcntl
    with (folder / "lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        saved = folder / "signature.bin"
        if saved.exists():
            sys.stdout.buffer.write(saved.read_bytes())
            return
        write_json(folder / "request.json", item)
        print(f"Waiting for local {role} signature {item['id'][:12]}", file=sys.stderr, flush=True)
        upload(f"owner-request-{ctx['run_id']}-{item['id']}", folder, ["request.json"])
        signed = check_response(response(ctx, item["id"]), item)
        saved.write_bytes(signed)
    # avbroot itself verifies this signature against the supplied public key before using it.
    sys.stdout.buffer.write(signed)


if __name__ == "__main__":
    main()
