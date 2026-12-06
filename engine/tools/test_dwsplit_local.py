#!/usr/bin/env python3
"""Run the reviewed sibling regression suite with host/network commands guarded.

Does not run rc.common, start a service, install a package or contact a device.
The original source/tests are read without modification or bytecode artifacts.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=ROOT.parent / "openwrt-carrier-routing-dwsplit")
    args = parser.parse_args()
    repo = args.source.resolve()
    pkg = repo / "pkg" if (repo / "pkg").is_dir() else repo / "luci-app-dwsplit-源码/pkg"
    profile = json.loads((ROOT / "internal/policy/dwsplit-profile.json").read_text())
    before = {}
    for entry in profile["files"]:
        path = pkg / entry["path"]
        if path.is_symlink() or not path.is_file():
            raise SystemExit(f"Missing/non-regular reviewed source: {path}")
        value = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
        if value != entry["sha256"]:
            raise SystemExit(f"Unreviewed source; inspect before running tests: {path}")
        before[path] = value
    test_path = repo / "tests/test_regressions.py"
    spec = importlib.util.spec_from_file_location("local_dwsplit_regressions", test_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    def guarded_shell(self, commands):
        with tempfile.TemporaryDirectory(prefix="hpc-dwsplit-") as tmp:
            # Pass paths as positional arguments, never interpolate them as shell code.
            header = r'''
. "$1"
DATA_DIR="$2/data"; mkdir "$DATA_DIR"
STATUS_FILE="$2/status.json"; EMERGENCY_FILE="$2/emergency"
ROUTE_LOCK="$2/lock"; OWNED_FILE="$2/owned"
SNAPSHOT_DIR="$2/snapshots"; mkdir "$SNAPSHOT_DIR"
deny() { printf 'unexpected unmocked router operation: %s\n' "$*" >&2; exit 97; }
ip() { deny ip "$@"; }; nft() { deny nft "$@"; }; ubus() { deny ubus "$@"; }
uci() { deny uci "$@"; }; ping() { deny ping "$@"; }; probe_ping() { deny probe_ping "$@"; }
wget() { deny wget "$@"; }; curl() { deny curl "$@"; }
cron_setup() { deny cron_setup; }; cron_restart() { :; }; log() { :; }; flock() { :; }
sed() { case "$*" in *'/etc/crontabs/root'*) return 0;; *) command sed "$@";; esac; }
'''
            result = subprocess.run(
                ["/bin/sh", "-c", header + commands, "guarded-test", str(module.INIT), tmp],
                text=True, capture_output=True, timeout=15,
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C"},
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            return result.stdout

    module.RegressionTests.shell = guarded_shell
    suite = unittest.defaultTestLoader.loadTestsFromModule(module)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    for path, value in before.items():
        after = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
        if after != value:
            raise SystemExit(f"Source unexpectedly changed during tests: {path}")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
