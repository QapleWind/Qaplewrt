#!/usr/bin/env python3
"""Pack official OpenWrt userspace with the pinned Alpine test kernel/tools.
No networking, host share, production configuration or package install scripts.
The result has a RAM root and real procd/ubus/rc.common; an optional private
ext4 image holds persistence test data.
"""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import tarfile

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--archive', type=Path, required=True)
p.add_argument('--alpine-root', type=Path, required=True)
p.add_argument('--root', type=Path, required=True)
p.add_argument('--test-binary', type=Path, required=True)
p.add_argument('--entry-binary', type=Path, required=True)
p.add_argument('--overlay', type=Path, default=Path('../openwrt-carrier-routing-dwsplit/integration/hpc/openwrt/root'))
p.add_argument('--output', type=Path, required=True)
a = p.parse_args()
expected = '3eaefd63c6111d11457dee5c726a8259e7b03d0165def94aebc6c95066adf655'
if hashlib.sha256(a.archive.read_bytes()).hexdigest() != expected:
    raise ValueError('OpenWrt 24.10.7 official rootfs SHA256 mismatch')
overlay_lock = json.loads(Path(__file__).with_name('openwrt-overlay-lock.json').read_text())
if {str(p.relative_to(a.overlay)) for p in a.overlay.rglob('*') if p.is_file() or p.is_symlink()} != {v['path'] for v in overlay_lock['files']}:
    raise ValueError('unreviewed OpenWrt overlay file list')
for item in overlay_lock['files']:
    path = a.overlay / item['path']
    if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != item['sha256']:
        raise ValueError('OpenWrt overlay checksum mismatch')
a.root.mkdir(mode=0o700, parents=True, exist_ok=False)
root = a.root.resolve()
with tarfile.open(a.archive) as archive:
    for m in archive:
        name = m.name.removeprefix('./')
        if not name or name == '.':
            continue
        rel = PurePosixPath(name)
        if rel.is_absolute() or '..' in rel.parts:
            raise ValueError('unsafe archive member')
        dst = root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if not dst.parent.resolve().is_relative_to(root):
            raise ValueError('archive parent escapes guest root')
        if m.isdir():
            dst.mkdir(exist_ok=True)
        elif m.issym():
            dst.symlink_to(m.linkname)
        elif m.isfile():
            if dst.is_symlink():
                dst.unlink()
            with archive.extractfile(m) as src, dst.open('wb') as out:
                shutil.copyfileobj(src, out)
            dst.chmod(m.mode & 0o777)
# Keep Alpine ABI private; OpenWrt procd/ubus and their libraries stay untouched.
for directory in ('lib', 'usr/lib'):
    shutil.copytree(a.alpine_root / directory, root / 'alpine' / directory, symlinks=True, dirs_exist_ok=True)
for name in ('sbin/ip', 'usr/sbin/nft', 'usr/sbin/conntrack', 'bin/busybox', 'bin/kmod'):
    dst = root / 'alpine' / name
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(a.alpine_root / name, dst)
for applet in ('depmod', 'modprobe'):
    (root / 'alpine/sbin' / applet).symlink_to('../bin/kmod')
for name, src in {'ip': 'sbin/ip', 'nft': 'usr/sbin/nft', 'conntrack': 'usr/sbin/conntrack'}.items():
    dst = root / 'usr/sbin' / name
    if dst.is_symlink():
        dst.unlink()
    dst.write_text('#!/bin/sh\nexec /alpine/lib/ld-musl-aarch64.so.1 --library-path /alpine/lib:/alpine/usr/lib /alpine/' + src + ' "$@"\n')
    dst.chmod(0o755)
# The fixed 1.4.4 bridge uses flock semantics supplied by the pinned BusyBox.
if (root / 'usr/bin/flock').is_symlink():
    (root / 'usr/bin/flock').unlink()
(root / 'usr/bin/flock').write_text('#!/bin/sh\nexec /alpine/lib/ld-musl-aarch64.so.1 --library-path /alpine/lib /alpine/bin/busybox flock "$@"\n')
(root / 'usr/bin/flock').chmod(0o755)
shutil.copytree(a.alpine_root / 'lib/modules', root / 'lib/modules', dirs_exist_ok=True)
shutil.copytree(a.overlay, root, dirs_exist_ok=True)
for dest in ('dwsplit-exec', 'usr/sbin/dwsplit-exec'):
    shutil.copy2(a.entry_binary, root / dest)
    (root / dest).chmod(0o755)
shutil.copy2(a.test_binary, root / 'netnslab.test')
(root / 'netnslab.test').chmod(0o755)
for name in ('executor.yaml', 'executor-environment.yaml', 'health.yaml', 'unified-session.jsonl'):
    dest = root / 'work/examples' / name
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(Path('examples') / name, dest)
shutil.copytree('internal/policy/testdata/dwsplit-1.4.4', root / 'work/internal/policy/testdata/dwsplit-1.4.4')
# Start only ubus/procd and the test runner; never start network, NTP, SSH, DNS,
# firewall, updater or an interactive shell from the official default init list.
for child in (root / 'etc/rc.d').iterdir():
    child.unlink()
(root / 'etc/rc.d/S01hpc-tests').symlink_to('/usr/libexec/hpc-openwrt-tests')
(root / 'etc/inittab').write_text('::sysinit:/etc/init.d/rcS S boot\n')
(root / 'usr/libexec/hpc-openwrt-tests').write_text('''#!/bin/sh
exec >/dev/console 2>&1
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
for attempt in $(seq 1 10); do ubus list >/dev/null 2>&1 && break; sleep 1; done
cat /etc/openwrt_release
printf 'PID1='; cat /proc/1/comm
uname -r
nft --version
ip -Version
if [ -f /persist/hpc-reboot-marker.json ]; then
 HPC_KERNEL_TEST=1 HPC_DISK_TEST=1 /netnslab.test -test.v -test.run '^TestPersistentDiskAcrossBoot$' -test.timeout=30s
 TASK_TEST_STATUS=$?
else
 HPC_KERNEL_TEST=1 HPC_OPENWRT_TEST=1 /netnslab.test -test.v -test.timeout=150s
 TASK_TEST_STATUS=$?
 if [ "$TASK_TEST_STATUS" = 0 ] && [ -e /dev/vda ]; then
  HPC_KERNEL_TEST=1 HPC_DISK_TEST=1 /netnslab.test -test.v -test.run '^TestPersistentDiskAcrossBoot$' -test.timeout=30s
  TASK_TEST_STATUS=$?
 fi
fi
echo HPC_OPENWRT_TEST_EXIT=$TASK_TEST_STATUS
poweroff -f
''')
(root / 'usr/libexec/hpc-openwrt-tests').chmod(0o755)
(root / 'init').write_text('''#!/bin/sh
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mkdir -p /proc /sys /dev /run /tmp /persist
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t tmpfs tmpfs /tmp
mkdir -p /tmp/lock /run/netns
ln -s /run /tmp/run
/alpine/lib/ld-musl-aarch64.so.1 --library-path /alpine/lib:/alpine/usr/lib /alpine/sbin/depmod -a
for module in veth nf_tables nft_ct nft_chain_nat nft_masq nf_conntrack_netlink virtio_blk; do
 /alpine/lib/ld-musl-aarch64.so.1 --library-path /alpine/lib:/alpine/usr/lib /alpine/sbin/modprobe "$module"
done
case " $(cat /proc/cmdline) " in *' hpc.private_disk=1 '*)
 for attempt in 1 2 3; do [ -e /dev/vda ] && break; sleep 1; done
 [ -e /dev/vda ] || { echo HPC_PERSIST_DISK_MISSING; echo HPC_OPENWRT_TEST_EXIT=1; poweroff -f; }
 /alpine/lib/ld-musl-aarch64.so.1 --library-path /alpine/lib:/alpine/usr/lib /alpine/sbin/modprobe ext4
 mount -t ext4 /dev/vda /persist || { echo HPC_PERSIST_MOUNT_FAILED; echo HPC_OPENWRT_TEST_EXIT=1; poweroff -f; }
 echo HPC_PERSIST_DISK=ext4
 ;; esac
echo HPC_OPENWRT_INIT_READY
exec /sbin/procd -S -d 1
''')
(root / 'init').chmod(0o755)

def entry(out, name, mode, data=b'', devmajor=0, devminor=0):
    encoded = name.encode() + b'\0'
    fields = [1, mode, 0, 0, 1, 0, len(data), 0, 0, devmajor, devminor, len(encoded), 0]
    header = b'070701' + b''.join(f'{v:08x}'.encode() for v in fields)
    out.write(header + encoded)
    out.write(b'\0' * (-(len(header) + len(encoded)) % 4))
    out.write(data)
    out.write(b'\0' * (-len(data) % 4))

with a.output.open('wb') as raw, gzip.GzipFile(fileobj=raw, mode='wb', mtime=0) as out:
    for parent, dirs, files in os.walk(root, followlinks=False):
        dirs.sort(); files.sort()
        for name in dirs + files:
            path = Path(parent) / name
            st = path.lstat()
            if stat.S_ISLNK(st.st_mode):
                data = os.readlink(path).encode()
            elif stat.S_ISREG(st.st_mode):
                data = path.read_bytes()
            else:
                data = b''
            entry(out, str(path.relative_to(root)), st.st_mode, data)
    entry(out, 'dev/console', stat.S_IFCHR | 0o600, devmajor=5, devminor=1)
    entry(out, 'TRAILER!!!', 0)
print(a.output)
