#!/usr/bin/env python3
"""Compile and exercise the actual NetVSC all-multicast callbacks, no NIC needed."""
import pathlib
import re
import subprocess
import sys
import tempfile


def main():
    source = pathlib.Path(sys.argv[1]).read_text()
    functions = []
    for name in ('hn_dev_allmulticast_enable', 'hn_dev_allmulticast_disable'):
        match = re.search(r'static int\n' + name + r'\([^\n]+\)\n\{.*?\n\}', source, re.S)
        if not match:
            raise SystemExit(f'callback not found: {name}')
        functions.append(match.group())
    fixture = r'''
#include <assert.h>
#include <stdint.h>
#include <errno.h>
#include <stdio.h>
#define NDIS_PACKET_TYPE_DIRECTED 0x1
#define NDIS_PACKET_TYPE_ALL_MULTICAST 0x4
#define NDIS_PACKET_TYPE_BROADCAST 0x8
#define NDIS_PACKET_TYPE_PROMISCUOUS 0x20
struct hn_data { int unused; };
struct rte_eth_dev_data { void *dev_private; int promiscuous, all_multicast; };
struct rte_eth_dev { struct rte_eth_dev_data *data; };
static uint32_t last_filter;
static int host_error, vf_calls, vf_error;
static int hn_rndis_set_rxfilter(struct hn_data *hv, uint32_t filter)
{ (void)hv; last_filter = filter; return host_error; }
static int hn_vf_allmulticast_enable(struct rte_eth_dev *dev)
{ (void)dev; vf_calls++; return vf_error; }
static int hn_vf_allmulticast_disable(struct rte_eth_dev *dev)
{ (void)dev; vf_calls--; return vf_error; }
'''
    fixture += '\n'.join(functions)
    fixture += r'''
int main(void)
{
    struct hn_data hv = {0};
    struct rte_eth_dev_data data = { .dev_private = &hv };
    struct rte_eth_dev dev = { .data = &data };
    for (int promisc = 1; promisc >= 0; promisc--) {
        data.promiscuous = promisc;
        for (int old_multi = 0; old_multi < 2; old_multi++) {
            data.all_multicast = old_multi;
            vf_calls = 0;
            assert(!hn_dev_allmulticast_enable(&dev));
            /* Bridged unicast requires PROMISCUOUS even with all-multicast. */
            assert(promisc ? (last_filter & NDIS_PACKET_TYPE_PROMISCUOUS) :
                   (last_filter == (NDIS_PACKET_TYPE_DIRECTED |
                    NDIS_PACKET_TYPE_BROADCAST | NDIS_PACKET_TYPE_ALL_MULTICAST)));
            assert(vf_calls == 1);
            assert(!hn_dev_allmulticast_disable(&dev));
            assert(promisc ? (last_filter & NDIS_PACKET_TYPE_PROMISCUOUS) :
                   (last_filter == (NDIS_PACKET_TYPE_DIRECTED | NDIS_PACKET_TYPE_BROADCAST)));
            assert(vf_calls == 0);
            host_error = -EIO;
            assert(hn_dev_allmulticast_enable(&dev) == -EIO && !vf_calls);
            assert(hn_dev_allmulticast_disable(&dev) == -EIO && !vf_calls);
            host_error = 0;
        }
    }
    vf_error = -ENOTSUP;
    assert(hn_dev_allmulticast_enable(&dev) == -ENOTSUP);
    assert(hn_dev_allmulticast_disable(&dev) == -ENOTSUP);
    puts("NetVSC RX filter callbacks: PASS");
    return 0;
}
'''
    with tempfile.TemporaryDirectory(prefix='netvsc-rxfilter-') as tmp:
        src = pathlib.Path(tmp) / 'test.c'
        binary = pathlib.Path(tmp) / 'test'
        src.write_text(fixture)
        subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                        str(src), '-o', str(binary)], check=True)
        subprocess.run([str(binary)], check=True)


if __name__ == '__main__':
    main()
