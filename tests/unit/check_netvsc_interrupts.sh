#!/usr/bin/env bash
# Run deterministic tests against the patched hn_intr.c, without a NIC/root.
set -euo pipefail
dpdk_source=${1:?Usage: bash check_netvsc_interrupts.sh DPDK_SOURCE DPDK_SDK_PREFIX}
sdk=${2:?Usage: bash check_netvsc_interrupts.sh DPDK_SOURCE DPDK_SDK_PREFIX}
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
trial_dir=$(mktemp -d)
trap 'rm -f "$trial_dir/test"; rmdir "$trial_dir"' EXIT
export PKG_CONFIG_PATH="$sdk/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
# Test PMD-private entry points using the same SDK headers as the driver.
# shellcheck disable=SC2046
"${CC:-cc}" -O2 -Wall -Wextra -Werror -DALLOW_INTERNAL_API \
    $(pkg-config --cflags libdpdk) \
    -I"$dpdk_source/lib/eal/include" -I"$dpdk_source/drivers/net/netvsc" \
    "$here/test_netvsc_interrupts.c" -L"$sdk/lib" \
    -lrte_ring -lrte_eal -lrte_log -lrte_kvargs -lrte_telemetry -lrte_argparse \
    -pthread -lm -ldl -lnuma -o "$trial_dir/test"
LD_LIBRARY_PATH="$sdk/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" timeout 10 "$trial_dir/test"
