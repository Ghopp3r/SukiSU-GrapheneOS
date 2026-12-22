# SPDX-License-Identifier: GPL-2.0-only
"""Exchange public signing requests using immutable GitHub Actions artifacts."""

import concurrent.futures
import functools
import io
import json
import os
import re
import socket
import subprocess
import time
import zipfile
from collections import deque

from common import CI_REPO, require, retry_transfer, sha


@functools.lru_cache(maxsize=1)
def raw_options():
    help_text = subprocess.check_output(["gh", "api", "--help"])
    return ["--allow-escape-sequences"] if b"--allow-escape-sequences" in help_text else []


def command(endpoint):
    require(not endpoint.startswith("/") and ".." not in endpoint, "Invalid API path")
    return ["gh", "api", *raw_options(), f"repos/{CI_REPO}/" + endpoint]


def api(endpoint, body=None, method=None):
    args = command(endpoint)
    if body is not None:
        args += ["--method", method or "POST", "--input", "-"]
        data = subprocess.check_output(args, input=json.dumps(body).encode(), timeout=90)
    else:
        require(method in (None, "GET"), "Only read requests can be retried")
        data = retry_transfer(lambda: subprocess.check_output(args, timeout=90), "GitHub read")
    return json.loads(data) if data else None


def run_record(run_id, commit, workflow, *, completed=False):
    require(run_id.isdigit(), "Expected a numeric Actions run")
    record = api("actions/runs/" + run_id)
    require(record["path"] == ".github/workflows/" + workflow
            and record["head_sha"] == commit and record["head_branch"] == "main"
            and record["event"] == "workflow_dispatch" and record["run_attempt"] == 1
            and record["actor"]["login"] == CI_REPO.split("/")[0], "Unexpected workflow origin")
    for field in ("repository", "head_repository"):
        require(record[field]["full_name"] == CI_REPO, "Unexpected repository")
    if completed:
        require(record["status"] == "completed" and record["conclusion"] == "success",
                "The selected workflow must have succeeded")
    return record


def artifacts(run_id):
    return api(f"actions/runs/{run_id}/artifacts?per_page=100")["artifacts"]


def small_member(meta, name):
    require(not meta["expired"] and 0 < meta["size_in_bytes"] < 128 * 1024,
            "Invalid public message size")
    data = subprocess.check_output(command(f"actions/artifacts/{meta['id']}/zip"), timeout=90)
    from owner_protocol import digest
    require("sha256:" + digest(data) == meta["digest"], "Public artifact checksum mismatch")
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        require(z.namelist() == [name] and z.infolist()[0].file_size <= 65536,
                "Unexpected public message contents")
        return z.read(name)


def small_artifact(meta, name):
    return json.loads(small_member(meta, name))


def upload(name, folder, files, days=1):
    request = {"name": name, "directory": str(folder.resolve()), "files": files, "days": days}
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(900)
        connection.connect(os.environ["OWNER_ARTIFACT_SOCKET"])
        connection.sendall(json.dumps(request).encode() + b"\n")
        with connection.makefile("rb") as reader:
            reply = json.loads(reader.readline(16384))
    require("error" not in reply and isinstance(reply.get("id"), int),
            "Artifact bridge failed: " + str(reply.get("error", "invalid response")))
    return reply


def response(ctx, request_id, timeout=1800):
    title = f"Owner response {ctx['run_id']} {request_id}"
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        rows = api("actions/workflows/owner_response.yml/runs?event=workflow_dispatch"
                   "&branch=main&per_page=100")["workflow_runs"]
        matches = [r for r in rows if r["display_title"] == title]
        require(len(matches) <= 1, "More than one response run matched")
        if matches:
            row = matches[0]
            if row["status"] == "completed":
                run_record(str(row["id"]), ctx["commit"], "owner_response.yml", completed=True)
                name = f"owner-response-{ctx['run_id']}-{request_id}"
                items = [a for a in artifacts(str(row["id"])) if a["name"] == name]
                require(len(items) == 1, "Missing signature response")
                return small_artifact(items[0], "response.json")
        time.sleep(4)
    raise TimeoutError("The local signer did not return this public response in time")


def dispatch_response(ctx, request_id, reply, folder):
    require(api("commits/main")["sha"] == ctx["commit"], "Main changed during signing")
    body = {
        "ref": "main", "inputs": {
            "parent_run": ctx["run_id"], "request_id": request_id,
            "reply": json.dumps(reply, separators=(",", ":")),
        },
    }
    api("actions/workflows/owner_response.yml/dispatches", body)
    # This receipt records public signature data only, making a repeated send unnecessary.
    (folder / (request_id + "-sent.json")).write_text(json.dumps(reply) + "\n")


def range_payload(raw, start, end, total):
    separator = b"\r\n\r\n" if b"\r\n\r\n" in raw else b"\n\n"
    header, marker, payload = raw.partition(separator)
    require(marker and header.splitlines()[0].split()[1:2] == [b"206"],
            "The artifact server did not honor the requested range")
    fields = re.findall(rb"(?im)^content-range: bytes (\d+)-(\d+)/(\d+)\r?$", header)
    require(len(fields) == 1 and tuple(map(int, fields[0])) == (start, end, total)
            and len(payload) == end - start + 1, "Artifact range or length mismatch")
    return payload


def fetch_range(meta, start, end):
    def transfer():
        args = command(f"actions/artifacts/{meta['id']}/zip")
        args += ["--include", "-H", f"Range: bytes={start}-{end}"]
        raw = subprocess.check_output(args, timeout=180)
        return range_payload(raw, start, end, meta["size_in_bytes"])

    return retry_transfer(transfer, f"Public artifact range {start}")


def download_large(meta, path):
    require(not path.exists() and not path.is_symlink() and not meta["expired"]
            and re.fullmatch("sha256:[0-9a-f]{64}", meta["digest"])
            and 0 < meta["size_in_bytes"] < 4 * 1024 ** 3, "Invalid OTA artifact")
    total = meta["size_in_bytes"]
    block = 32 * 1024 ** 2
    # Bind a partial transfer to its original digest. Never reuse bytes across packages.
    partial = path.with_name(f".{path.name}.{meta['digest'][7:]}.partial")
    require(not partial.is_symlink(), "Refusing a linked transfer target")
    offset = 0
    if partial.exists():
        require(partial.is_file() and partial.stat().st_nlink == 1, "Invalid transfer file")
        offset = partial.stat().st_size
        require(offset <= total, "Partial artifact is larger than the expected download")
    ranges = iter((start, min(start + block, total) - 1)
                  for start in range(offset, total, block))
    with partial.open("ab") as output, concurrent.futures.ThreadPoolExecutor(4) as pool:
        pending = deque()

        def queue_next():
            item = next(ranges, None)
            if item is not None:
                start, end = item
                pending.append((end, pool.submit(fetch_range, meta, start, end)))

        for _ in range(4):
            queue_next()
        while pending:
            end, future = pending.popleft()
            output.write(future.result())
            print(f"Downloaded {end + 1}/{total} artifact bytes", flush=True)
            queue_next()
    require(partial.stat().st_size == total and "sha256:" + sha(partial) == meta["digest"],
            "OTA artifact checksum mismatch. Review the transfer and use a fresh directory.")
    require(not path.exists(), "Another download already completed")
    partial.rename(path)
