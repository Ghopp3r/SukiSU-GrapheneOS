#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Add avbroot's standard helper option to upstream setup signing commands."""

import os
import sys
from pathlib import Path

from common import ROOT, require, runner_root


def main():
    args = sys.argv[1:]
    executable = Path(os.environ["OWNER_REAL_BIN"]) / "avbroot"
    require(Path(sys.argv[0]).name == "avbroot", "Unexpected tool wrapper")
    if args[:2] in (["avb", "pack"], ["ota", "patch"]):
        runner_root()
        require("--signing-helper" not in args and "--force" not in args,
                "Do not override the signing or verification policy")
        args += ["--signing-helper", str(ROOT / "scripts/owner_helper.py")]
    os.execv(executable, [str(executable), *args])


if __name__ == "__main__":
    main()
