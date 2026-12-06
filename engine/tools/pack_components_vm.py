#!/usr/bin/env python3
"""Pack pinned real components into a new, NIC-free RAM-only test guest."""
import argparse
import gzip
import hashlib
import os
from pathlib import Path
import shutil
import stat

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--base-root', type=Path, required=True)
p.add_argument('--root', type=Path, required=True)
p.add_argument('--test-binary', type=Path, required=True)
p.add_argument('--agent-binary', type=Path, required=True)
p.add_argument('--entry-binary', type=Path, required=True)
p.add_argument('--sing-box', type=Path, required=True)
p.add_argument('--sing-box-licenses', type=Path, required=True)
p.add_argument('--adguard', type=Path, required=True)
p.add_argument('--output', type=Path, required=True)
p.add_argument('--test-pattern', default='TestComponents')
a = p.parse_args()
for path, want in [(a.sing_box, 'e0a13d14fff5aeb9ec96d587856b865ef3ad1078444c1e6ef73107c9fb3e5ad5'),
                   (a.adguard, '64a9b6fc6269247f1973cddbf285aa6ce866d11bd29546b0f4135ba31d2283c8')]:
    if hashlib.sha256(path.read_bytes()).hexdigest() != want:
        raise ValueError('pinned runtime checksum mismatch')
if not a.test_pattern.replace('_', '').isalnum():
    raise ValueError('test pattern must be a simple test-name prefix')
shutil.copytree(a.base_root, a.root, symlinks=True)
root = a.root.resolve()
for src, dst in [(a.test_binary, root/'netnslab.test'), (a.agent_binary, root/'hpc-agent'),
		 (a.entry_binary, root/'dwsplit-exec'),
                 (a.sing_box, root/'components/sing-box'), (a.adguard, root/'components/AdGuardHome')]:
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    dst.chmod(0o755)
shutil.copytree(a.sing_box_licenses, root/'components/licenses/sing-box')
shutil.copy2('docs/licenses/AdGuardHome-GPL-3.0.txt', root/'components/licenses/AdGuardHome-GPL-3.0.txt')
for name in ['components.yaml', 'runtime.yaml', 'runtime-clients.yaml', 'executor-environment.yaml', 'health.yaml']:
    dst = root/'work/examples'/name
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(Path('examples')/name, dst)
shutil.copytree('internal/policy/testdata/dwsplit-1.4.4', root/'work/internal/policy/testdata/dwsplit-1.4.4', dirs_exist_ok=True)
(root/'init').write_text('''#!/bin/sh
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
/bin/busybox --install -s /bin
/bin/busybox --install -s /sbin
mkdir -p /run /tmp /var
[ -e /var/run ] || ln -s /run /var/run
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t tmpfs tmpfs /run
mkdir -p /run/netns
depmod -a
for module in veth nf_tables nft_ct nft_chain_nat nft_masq nft_redir; do modprobe "$module"; done
/components/sing-box version
/components/AdGuardHome --version
HPC_KERNEL_TEST=1 HPC_COMPONENT_TEST=1 /netnslab.test -test.v -test.timeout=150s -test.run=''' + a.test_pattern + '''
TASK_COMPONENT_STATUS=$?
echo HPC_COMPONENT_TEST_EXIT=$TASK_COMPONENT_STATUS
poweroff -f
''')
(root/'init').chmod(0o755)

def entry(out, name, mode, data=b'', major=0, minor=0):
    encoded = name.encode()+b'\0'
    fields = [1,mode,0,0,1,0,len(data),0,0,major,minor,len(encoded),0]
    header = b'070701'+b''.join(f'{v:08x}'.encode() for v in fields)
    out.write(header+encoded)
    out.write(b'\0'*(-(len(header)+len(encoded)) % 4))
    out.write(data)
    out.write(b'\0'*(-len(data) % 4))

with a.output.open('wb') as raw, gzip.GzipFile(fileobj=raw,mode='wb',mtime=0) as out:
    for parent, dirs, files in os.walk(root,followlinks=False):
        dirs.sort();files.sort()
        if Path(parent)==root:
            dirs[:] = [d for d in dirs if d not in ('boot','proc','sys')]
        for name in dirs+files:
            path=Path(parent)/name;st=path.lstat()
            data=os.readlink(path).encode() if stat.S_ISLNK(st.st_mode) else path.read_bytes() if stat.S_ISREG(st.st_mode) else b''
            entry(out,str(path.relative_to(root)),st.st_mode,data)
    for name in ['proc','sys']:
        entry(out,name,stat.S_IFDIR|0o755)
    entry(out,'dev/console',stat.S_IFCHR|0o600,major=5,minor=1)
    entry(out,'TRAILER!!!',0)
print(a.output)
