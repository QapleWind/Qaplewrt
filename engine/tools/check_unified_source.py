#!/usr/bin/env python3
"""Read-only check of the canonical bridge and the unchanged reviewed baseline."""
import argparse
import hashlib
import json
from pathlib import Path

root = Path(__file__).resolve().parents[1]
p = argparse.ArgumentParser(description=__doc__)
p.add_argument("--source", type=Path, default=root.parent / "openwrt-carrier-routing-dwsplit")
a = p.parse_args()
canonical = a.source / "integration/hpc/isolated-bridge.sh"
vendored = root / "internal/netnslab/testdata/isolated-bridge.sh"
for path in (canonical, vendored):
    if path.is_symlink() or not path.is_file():
        raise SystemExit("expected regular bridge file: " + str(path))
if canonical.read_bytes() != vendored.read_bytes():
    raise SystemExit("unreviewed bridge drift; review before updating the embedded copy")
pkg = a.source / "luci-app-dwsplit-源码/pkg"
profile = json.loads((root / "internal/policy/dwsplit-profile.json").read_text())
for item in profile["files"]:
    path = pkg / item["path"]
    if path.is_symlink() or not path.is_file():
        raise SystemExit("expected regular baseline: " + item["path"])
    if "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest() != item["sha256"]:
        raise SystemExit("baseline drift: " + item["path"])
overlay = a.source / "integration/hpc/openwrt/root"
overlay_lock = json.loads((root / "tools/openwrt-overlay-lock.json").read_text())
expected_paths = {item["path"] for item in overlay_lock["files"]}
actual_paths = {str(p.relative_to(overlay)) for p in overlay.rglob("*") if p.is_file() or p.is_symlink()}
if actual_paths != expected_paths:
    raise SystemExit("unreviewed OpenWrt overlay files")
for item in overlay_lock["files"]:
    path = overlay / item["path"]
    if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != item["sha256"]:
        raise SystemExit("OpenWrt overlay drift: " + item["path"])
print(json.dumps({"schema": "dwsplit.unified-source-check/v1alpha1", "can_apply": False,
                  "baseline_version": profile["version"], "baseline_files_unchanged": len(profile["files"]),
                  "bridge_matches_canonical": True,
                  "bridge_sha256": hashlib.sha256(canonical.read_bytes()).hexdigest(),
                  "openwrt_overlay_files_verified": len(overlay_lock["files"])}, indent=2))
