#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Save only a public signature or signed Custota metadata in a response workflow."""

import json
import os
import re
from pathlib import Path

from common import DIGEST, require, write_json
from owner_io import run_record
from owner_protocol import decoded


def main():
    parent, request_id = os.environ["OWNER_PARENT_RUN"], os.environ["OWNER_REQUEST_ID"]
    require(parent.isdigit() and re.fullmatch(DIGEST, request_id), "Invalid response identity")
    reply = json.loads(os.environ["OWNER_REPLY"])
    ctx = reply["context"]
    require(ctx["run_id"] == parent and ctx["commit"] == os.environ["GITHUB_SHA"]
            and reply["request_id"] == request_id, "Wrong response context")
    record = run_record(parent, ctx["commit"], "owner_release.yml")
    require(record["status"] == "in_progress", "The requesting build is no longer active")
    if reply["kind"] == "signature":
        require(set(reply) == {"context", "request_id", "kind", "signature"}
                and len(decoded(reply["signature"], 4096)) in (512, 3309),
                "Unexpected signature response")
    else:
        require(reply["kind"] == "custota"
                and set(reply) == {"context", "request_id", "kind", "csig", "ota_sha256"}
                and re.fullmatch(DIGEST, reply["ota_sha256"])
                and len(decoded(reply["csig"], 16384)) > 512, "Unexpected Custota response")
    target = Path(os.environ["RUNNER_TEMP"]) / "owner-response"
    target.mkdir()
    write_json(target / "response.json", reply)


if __name__ == "__main__":
    main()
