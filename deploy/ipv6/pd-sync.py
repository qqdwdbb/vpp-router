#!/usr/bin/env python3
"""Compatibility entry: the synchroniser is deploy/sync/router-sync.py now.

Older units run `pd-sync.py --config <flat pd-sync JSON>`; router-sync converts
that format on load. Installed next to sync/ (installer layout) or in a staged
tree where sync/ is a sibling of ipv6/.
"""
from pathlib import Path
import runpy
import sys

here = Path(__file__).resolve().parent
for candidate in (here / 'sync' / 'router-sync.py', here.parent / 'sync' / 'router-sync.py'):
    if candidate.is_file():
        runpy.run_path(str(candidate), run_name='__main__')
        break
else:
    sys.exit('router-sync.py not found next to pd-sync.py')
