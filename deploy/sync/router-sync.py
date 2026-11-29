#!/usr/bin/env python3
"""vpp-router-sync: WAN follow, IPsec endpoints and IPv6-PD publication for VPP.

    router-sync.py --config /etc/vpp/router-sync.json   run the daemon
    router-sync.py migrate ...                         plan/apply a WAN move by hand
    router-sync.py convert-config FILE                 show an old pd-sync file in sections
"""
from pathlib import Path
import sys

# Run with python3 -I as well: the package sits next to this script.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from routersync.daemon import main  # noqa: E402

if __name__ == '__main__':
    sys.exit(main())
