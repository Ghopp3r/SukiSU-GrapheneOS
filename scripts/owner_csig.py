# SPDX-License-Identifier: GPL-2.0-only
"""Prepare the documented Custota v2 JSON for an external standard CMS signer."""

import json

from common import require
from ota_metadata import byte_range, verify_csig


def metadata(ota, package, vbmeta_digest):
    require(len(package.locations) == 7, "Review the Custota property file inventory")
    with ota.open("rb") as stream:
        rows = [{"name": name, "offset": offset, "size": size,
                 "digest": byte_range(stream, offset, size).hex()}
                for name, (offset, size) in package.locations.items()]
        data = {"version": 2, "files": rows, "vbmeta_digest": vbmeta_digest}
        verify_csig(stream, data, package.locations, vbmeta_digest)
    return json.dumps(data, separators=(",", ":")).encode()
