#!/usr/bin/env python3
"""Pack a prepared Alpine root and static Go kernel tests as a RAM-only guest.

No network or mount of host folders is added. Run from the controller project.
Root must contain Linux ARM64 busybox, iproute2, nftables, conntrack-tools and
matching linux-virt modules, obtained from official Alpine packages.
"""
import argparse
import gzip
import os
from pathlib import Path
import shutil
import stat

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("--root", type=Path, required=True)
p.add_argument("--test-binary", type=Path, required=True)
p.add_argument("--output", type=Path, required=True)
p.add_argument("--entry-binary", type=Path, required=True,
               help="static Linux ARM64 dwsplit-exec unified entry")
a = p.parse_args()
root = a.root.resolve()
shutil.copy2(a.test_binary, root / "netnslab.test")
(root / "netnslab.test").chmod(0o755)
shutil.copy2(a.entry_binary, root / "dwsplit-exec")
(root / "dwsplit-exec").chmod(0o755)
for name in ("executor-environment.yaml", "executor.yaml", "health.yaml", "unified-session.jsonl"):
    dst = root / "work/examples" / name
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(Path("examples") / name, dst)
shutil.copytree("internal/policy/testdata/dwsplit-1.4.4",
                root / "work/internal/policy/testdata/dwsplit-1.4.4",
                dirs_exist_ok=True)
(root / "init").write_text("""#!/bin/sh
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
/bin/busybox --install -s /bin
/bin/busybox --install -s /sbin
mkdir -p /run /var /tmp
[ -e /var/run ] || ln -s /run /var/run
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t tmpfs tmpfs /run
mkdir -p /run/netns /tmp
depmod -a
modprobe veth
modprobe nf_tables
modprobe nft_ct
modprobe nft_chain_nat
modprobe nft_masq
uname -a
nft --version
ip -Version
HPC_KERNEL_TEST=1 /netnslab.test -test.v -test.timeout=120s
TASK_TEST_STATUS=$?
echo HPC_KERNEL_TEST_EXIT=$TASK_TEST_STATUS
poweroff -f
""")
(root / "init").chmod(0o755)


def entry(out, name, mode, data=b"", devmajor=0, devminor=0):
    encoded = name.encode() + b"\0"
    fields = [1, mode, 0, 0, 1, 0, len(data), 0, 0, devmajor, devminor, len(encoded), 0]
    header = b"070701" + b"".join(f"{v:08x}".encode() for v in fields)
    out.write(header + encoded)
    out.write(b"\0" * (-(len(header) + len(encoded)) % 4))
    out.write(data)
    out.write(b"\0" * (-len(data) % 4))


with a.output.open("wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as out:
    for parent, dirs, files in os.walk(root, followlinks=False):
        dirs.sort()
        files.sort()
        if Path(parent) == root:
            dirs[:] = [d for d in dirs if d not in ("boot", "proc", "sys")]
        for name in dirs + files:
            path = Path(parent) / name
            relative = str(path.relative_to(root))
            st = path.lstat()
            if stat.S_ISLNK(st.st_mode):
                data = os.readlink(path).encode()
            elif stat.S_ISREG(st.st_mode):
                data = path.read_bytes()
            else:
                data = b""
            entry(out, relative, st.st_mode, data)
    for name in ("proc", "sys"):
        entry(out, name, stat.S_IFDIR | 0o755)
    entry(out, "dev/console", stat.S_IFCHR | 0o600, devmajor=5, devminor=1)
    entry(out, "TRAILER!!!", 0)
print(a.output)
