"""Atomic file replacement (same semantics as dnsmasq-lan.py's write_atomic)."""
import os
from pathlib import Path
import tempfile


def write_atomic(path, text, mode=0o644):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix='.' + path.name + '.')
    with os.fdopen(fd, 'w') as f:
        f.write(text)
    os.chmod(tmp, path.stat().st_mode & 0o7777 if path.exists() else mode)
    os.replace(tmp, path)
