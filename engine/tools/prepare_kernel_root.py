#!/usr/bin/env python3
"""Prepare a Linux ARM64 RAM guest from pinned official Alpine archives.

Downloads require --fetch; otherwise only verified local archives are read.
Package install scripts are never executed. No runtime is installed on the host.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import tarfile
import urllib.request
import zlib

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("--downloads", type=Path, required=True)
p.add_argument("--root", type=Path, required=True)
p.add_argument("--fetch", action="store_true")
a = p.parse_args()
lock = json.loads(Path(__file__).with_name("kernel-runtime-lock.json").read_text())
a.downloads.mkdir(parents=True, exist_ok=True)
for item in lock:
    if Path(item["file"]).name != item["file"] or not item["url"].startswith(
            "https://dl-cdn.alpinelinux.org/alpine/v3.22/"):
        raise ValueError("invalid runtime lock")
    target = a.downloads / item["file"]
    if not target.exists() and a.fetch:
        with urllib.request.urlopen(item["url"], timeout=120) as src, target.open("wb") as dst:
            shutil.copyfileobj(src, dst)
    if hashlib.sha256(target.read_bytes()).hexdigest() != item["sha256"]:
        raise ValueError("archive checksum mismatch: " + item["file"])

a.root.mkdir(mode=0o700, parents=True, exist_ok=False)
root = a.root.resolve()
for item in lock:
    with tarfile.open(a.downloads / item["file"], ignore_zeros=True) as archive:
        for member in archive:
            name = member.name
            while name.startswith("./"):
                name = name[2:]
            if not name or name == "." or name.startswith("."):
                continue
            path = PurePosixPath(name)
            if path.is_absolute() or ".." in path.parts:
                raise ValueError("invalid archive path")
            dst = root / path
            dst.parent.mkdir(parents=True, exist_ok=True)
            if not dst.parent.resolve().is_relative_to(root):
                raise ValueError("archive parent escapes guest root")
            if member.isdir():
                dst.mkdir(exist_ok=True)
            elif member.issym():
                if dst.is_symlink() or dst.exists():
                    dst.unlink()
                os.symlink(member.linkname, dst)
            elif member.isfile():
                if dst.is_symlink():
                    dst.unlink()
                with archive.extractfile(member) as src, dst.open("wb") as out:
                    shutil.copyfileobj(src, out)
                dst.chmod(member.mode & 0o777)
            elif member.islnk():
                source = root / member.linkname.lstrip("/")
                if not source.resolve().is_relative_to(root):
                    raise ValueError("hard link escapes guest root")
                if dst.is_symlink() or dst.exists():
                    dst.unlink()
                os.link(source, dst)
# Alpine EFI zboot wraps the gzip-compressed Image; VZ needs the raw Image.
kernel = (root / "boot/vmlinuz-virt").read_bytes()
offset = kernel.find(b"\x1f\x8b\x08")
image = zlib.decompress(kernel[offset:], 31)
if image[56:60] != b"ARM\x64":
    raise ValueError("invalid ARM64 Linux Image")
(root.parent / (root.name + ".Image")).write_bytes(image)
print(root)
