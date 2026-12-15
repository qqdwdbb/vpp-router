#!/usr/bin/env python3
"""Build the eight Linux management programs twice from the same Git commit."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
INSTALLER = 'deploy/install/vpp-router-install.sh'
TOOLS = ('gate-admin', 'vpp-egress-gate', 'vpp-firewall', 'vpp-interfaces',
         'vpp-monitor', 'vpp-proxy', 'vpp-system', 'vpp-wireguard')


def digest(path):
    sha = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            sha.update(block)
    return sha.hexdigest()


def build(source, work, arch, env, info):
    src = work / 'src'
    src.mkdir(parents=True)
    subprocess.run(['tar', '-xf', source, '-C', src], check=True)
    env = dict(env, GOCACHE=str(work / 'cache'))
    dest = work / 'bin'
    dest.mkdir()
    for tool in TOOLS:
        module = src / 'tools' / tool
        subprocess.run(['make', '-C', module, 'ARCHES=' + arch, 'OUT=' + str(dest)],
                       env=env, check=True)
        subprocess.run(['go', 'mod', 'verify'], cwd=module, env=env, check=True)
        (dest / f'{tool}-linux-{arch}').rename(dest / tool)

    (dest / 'BUILDINFO').write_text(info, encoding='utf-8')
    sums = ''.join(f'{digest(path)}  {path.name}\n' for path in sorted(dest.iterdir()))
    (dest / 'SHA256SUMS').write_text(sums, encoding='utf-8')
    # Explicit tar headers avoid host paths, timestamps, owners, umasks and PAX metadata.
    archive = work / f'vpp-go-tools-linux-{arch}.tar'
    with tarfile.open(archive, 'w', format=tarfile.USTAR_FORMAT) as tar:
        for path in sorted(dest.iterdir()):
            header = tarfile.TarInfo(path.name)
            header.mode = 0o755 if path.name in TOOLS else 0o644
            header.size = path.stat().st_size
            with path.open('rb') as stream:
                tar.addfile(header, stream)
    return archive


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('arch', choices=('amd64', 'arm64'))
    parser.add_argument('--out', type=Path, default=ROOT / 'out' / 'go-tools')
    args = parser.parse_args()
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    installer = subprocess.check_output(['git', 'show', f'{commit}:{INSTALLER}'], cwd=ROOT, text=True)
    version = re.search(r'^GO_VERSION=([0-9.]+)$', installer, re.M).group(1)
    env = dict(os.environ, GOENV='off', GOWORK='off', GOTOOLCHAIN='local',
               GOAMD64='v1', GOARM64='v8.0', GOEXPERIMENT='',
               GOFLAGS='-mod=readonly -buildvcs=false -pgo=off')
    actual = subprocess.check_output(['go', 'env', 'GOVERSION'], env=env, text=True).strip()
    if actual != 'go' + version:
        parser.error(f'expected go{version} from {INSTALLER}, found {actual}')
    info = f'commit={commit}\ngo={version}\nos=linux\narch={args.arch}\ncgo=0\n'
    print(info, flush=True)
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        source = root / 'source.tar'
        # Exclude untracked files, including local assets under go:embed web.
        subprocess.run(['git', 'archive', '-o', source, commit, '--',
                        *(f'tools/{tool}' for tool in TOOLS)], cwd=ROOT, check=True)
        first = build(source, root / 'first', args.arch, env, info)
        second = build(source, root / 'rebuild', args.arch, env, info)
        checksum = digest(first)
        if checksum != digest(second):
            for name in (*TOOLS, 'BUILDINFO', 'SHA256SUMS'):
                if digest(first.parent / 'bin' / name) != digest(second.parent / 'bin' / name):
                    print(f'mismatch: {name}')
            raise SystemExit('reproducibility check failed')
        args.out.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(first, args.out / first.name)
        line = f'{checksum}  {first.name}\n'
        (args.out / (first.name + '.sha256')).write_text(line, encoding='ascii')
        print(line, end='')


if __name__ == '__main__':
    main()
