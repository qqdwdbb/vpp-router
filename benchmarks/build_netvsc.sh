#!/usr/bin/env bash
# Build the same DPDK release as the router, with only NetVSC and testpmd.
set -euo pipefail
source_dir=${1:?Usage: bash build_netvsc.sh /path/to/dpdk-source /path/to/build}
build_dir=${2:?Usage: bash build_netvsc.sh /path/to/dpdk-source /path/to/build}
meson setup "$build_dir" "$source_dir" --buildtype=release \
    --default-library=static -Dplatform=generic -Dmax_lcores=16 \
    -Denable_drivers=bus/vmbus,bus/pci,bus/vdev,mempool/ring,net/netvsc \
    -Denable_apps=test-pmd -Dtests=false -Denable_docs=false \
    -Ddisable_libs=graph,node
ninja -C "$build_dir" -j "${JOBS:-1}"
