# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the exact candidate reader against bounded Linux user-copy contracts on Actions."""

import tempfile
from pathlib import Path

from common import ROOT, require, run, runner_root, sha
from sukisu_source import argv_lock, variant
from sukisu_verify import values


def between(text, start, end):
    require(text.count(start) == 1 and text.count(end) == 1, "Reader anchors changed")
    return text[text.index(start):text.index(end)]


def reader_source(driver):
    for path, expected in argv_lock()["files"].items():
        require(sha(driver.parent / path) == expected, "Unexpected input to the reader test")
    runtime = (driver / "runtime/ksud_integration.c").read_text()
    header = (driver / "include/nova_diag.h").read_text()
    enum = between(header, "enum nova_diag_event {", "extern atomic_t nova_diag_counts")
    reader = between(runtime, "static bool check_argv(", "void ksu_handle_execveat_ksud(")
    path = between(runtime, "static void ksu_execve_hook_ksud_common(",
                   "void ksu_execve_hook_ksud(")
    return enum + reader + path


def check(driver, cfg):
    runner_root()
    require(variant() == "argv", "Reader test requires the argument candidate")
    config = values(cfg)
    for key in ("ARM64", "ARM64_TAGGED_ADDR_ABI", "PREEMPT_COUNT", "MMU", "KSU"):
        require(config[key] == "y", "Unexpected build configuration for " + key)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "argv_reader.inc").write_text(reader_source(driver))
        run("cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-O2", "-I", root,
            ROOT / "ci/argv_test.c", "-o", root / "argv_test", cwd=root)
        run(root / "argv_test", cwd=root)
