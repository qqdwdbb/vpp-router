"""Exercise installer lifecycle functions without touching host services or devices."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).parents[2] / 'deploy/install/vpp-router-install.sh'
SOURCE = SCRIPT.read_text()


def function(name):
    start = SOURCE.index(name + '() {')
    return SOURCE[start:SOURCE.index('\n}', start) + 2]


LAN_HELPERS = ['prev_env', 'lan_members', 'lan_bridged', 'lan_if', 'gen_lan_ll', 'eui64_ll', 'pinned_lan_ll', 'site_bridged_nics']


class RouterInstallLifecycleTests(unittest.TestCase):
    def test_assignments_do_not_take_a_failing_condition_status(self):
        # In an assignment the status of $([ ... ] && echo ...) becomes the assignment's;
        # under set -E and the ERR trap a false condition aborts the installer
        # (an unauthenticated SOCKS5 upstream once did). Use ${var:+...} instead.
        import re
        pattern = re.compile(r'\b[A-Za-z_][A-Za-z0-9_]*="[^"]*\$\(\[[^)]*\]\s*&&')
        found = [f'{n}: {line.strip()}' for n, line in enumerate(SOURCE.splitlines(), 1) if pattern.search(line)]
        self.assertEqual(found, [])

    def test_singbox_is_installed_by_default(self):
        self.assertIn('ask_yn "安装 sing-box？" y', SOURCE)

    def test_gate_gets_no_proxy_rule_without_a_proxy_client(self):
        # VPP is not running in the harness, so install_gate prints the Gate command instead.
        setup = '''
GATE_CONFIG="$CONF/egress-gate.json"; WANT_GATE=1; GATE_DNS_PORT=1053; LAN_CIDR=192.168.9.1/24; LAN_ULA=
SINGBOX_DIR="$CONF/sing-box"; note(){ printf '%s\\n' "$*"; }
'''
        for other, expected in (('0', True), ('1', False)):
            with self.subTest(other_proxy=other):
                result = self.run_shell(['install_gate'], setup + f'OTHER_PROXY={other}\ninstall_gate\n')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual('--no-proxy' in result.stdout, expected, result.stdout)
        # An existing Gate configuration keeps its rules: nothing is added to the command.
        result = self.run_shell(['install_gate'], setup + 'mkdir -p "$CONF"; echo {} >"$GATE_CONFIG"\n'
                                'gate_lan_ipv6(){ :; }\nOTHER_PROXY=0\ninstall_gate\n')
        self.assertNotIn('--no-proxy', result.stdout)
        # The TPROXY device is a GSO TAP only where vpp-router-sync runs.
        for pd, expected in (('1', True), ('0', False)):
            with self.subTest(ipv6_pd=pd):
                result = self.run_shell(['install_gate'], setup + f'IPV6_PD={pd}\nOTHER_PROXY=0\ninstall_gate\n')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual('--proxy-gso' in result.stdout, expected, result.stdout)

    def test_other_proxy_is_asked_only_for_a_new_gate(self):
        body = '''
GATE_CONFIG="$CONF/egress-gate.json"; asked=0
ask_yn(){ asked=1; return 0; }
WANT_GATE=0; ask_other_proxy; echo "nogate $asked $OTHER_PROXY"
WANT_GATE=1; asked=0; ask_other_proxy; echo "new $asked $OTHER_PROXY"
mkdir -p "$CONF"; echo {} >"$GATE_CONFIG"; asked=0; ask_other_proxy; echo "existing $asked $OTHER_PROXY"
'''
        result = self.run_shell(['ask_other_proxy'], body)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.split('\n')[:3], ['nogate 0 0', 'new 1 1', 'existing 0 0'])

    def test_ipv4_only_ipsec_keeps_wan_sync_service(self):
        result = self.run_shell(['retire_pd_sync_unit', 'write_units'], '''
UNIT_DIR="$T/units"; LIBEXEC="$PREFIX/libexec/vpp-router"; CTL="$PREFIX/sbin/vpp-router-ctl"; RUN_DIR="$T/run"
SYNC_SERVICE=vpp-router-sync; OLD_PD_SERVICE=vpp-router-pd-sync; VPP_TAG=v26.06; DPDK_VERSION=26.03
DNSMASQ=0; IPV6_PD=0; IPSEC=1; CPU_CONF_CHANGED=0
mkdir -p "$UNIT_DIR"
system_cpus(){ :; }; write_panel_units(){ :; }; systemctl(){ return 0; }
write_units
cat "$UNIT_DIR/$SYNC_SERVICE.service"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(result.stdout, r'ExecStart=/usr/bin/python3 -I \S+/libexec/vpp-router/sync/router-sync.py --config \S+/conf/router-sync.json')
        self.assertNotIn('Alias=', result.stdout)
        self.assertIn('After=vpp-router.service', result.stdout)
        self.assertIn('RuntimeDirectoryPreserve=yes', result.stdout)

    def test_old_pd_sync_unit_is_retired(self):
        result = self.run_shell(['retire_pd_sync_unit'], '''
UNIT_DIR="$T/units"; OLD_PD_SERVICE=vpp-router-pd-sync; RUN_DIR="$T/run"
mkdir -p "$UNIT_DIR" "$RUN_DIR/vpp-router-pd-sync"; echo old >"$UNIT_DIR/$OLD_PD_SERVICE.service"
echo '{"managed": {}}' >"$RUN_DIR/vpp-router-pd-sync/state.json"
systemctl(){ printf '%s\n' "$*" >>"$T/systemctl.log"; }
retire_pd_sync_unit
test ! -e "$UNIT_DIR/$OLD_PD_SERVICE.service"
grep -q managed "$RUN_DIR/vpp-router-sync/state.json"
test ! -e "$RUN_DIR/vpp-router-pd-sync"
# Another file there keeps the directory.
echo old >"$UNIT_DIR/$OLD_PD_SERVICE.service"; mkdir -p "$RUN_DIR/vpp-router-pd-sync"
echo '{}' >"$RUN_DIR/vpp-router-pd-sync/wg0-nat66.json"
retire_pd_sync_unit
test -e "$RUN_DIR/vpp-router-pd-sync/wg0-nat66.json"
grep -qx 'disable --now vpp-router-pd-sync.service' "$T/systemctl.log"
# An alias symlink left by an earlier install is removed.
ln -s vpp-router-sync.service "$UNIT_DIR/$OLD_PD_SERVICE.service"
retire_pd_sync_unit
test ! -e "$UNIT_DIR/$OLD_PD_SERVICE.service" && test ! -L "$UNIT_DIR/$OLD_PD_SERVICE.service"
''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_panel_keeps_wan_monitor_without_ipsec_or_ipv6(self):
        result = self.run_shell(['retire_pd_sync_unit', 'write_units'], '''
UNIT_DIR="$T/units"; LIBEXEC="$PREFIX/libexec/vpp-router"; CTL="$PREFIX/sbin/vpp-router-ctl"; RUN_DIR="$T/run"
SYNC_SERVICE=vpp-router-sync; OLD_PD_SERVICE=vpp-router-pd-sync; VPP_TAG=v26.06; DPDK_VERSION=26.03
DNSMASQ=0; IPV6_PD=0; IPSEC=0; CPU_CONF_CHANGED=0
mkdir -p "$UNIT_DIR"
panel_wanted(){ return 0; }; system_cpus(){ :; }; write_panel_units(){ :; }; systemctl(){ return 0; }
write_units
cat "$UNIT_DIR/$SYNC_SERVICE.service"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('sync/router-sync.py --config ', result.stdout)
        self.assertIn('After=vpp-router.service', result.stdout)
        self.assertIn('RuntimeDirectoryPreserve=yes', result.stdout)

    def test_ipsec_arp_uses_transit_address_with_public_alias(self):
        result = self.run_shell(['ipsec_ns'], '''
IPSEC_NS=test-ipsec; IPSEC_WAN=wan0.100; VPPCTL=vppctl
vppctl(){ printf 'wan0.100 (up):\n  L3 203.0.113.2/32\n'; }
ip(){ printf '%s\n' "$*" >>"$T/ip.log"; }
log(){ :; }
ipsec_ns 0
grep -F 'netns exec test-ipsec sh -c echo 2 >/proc/sys/net/ipv4/conf/wan0.100/arp_announce' "$T/ip.log"
''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_post_does_not_wait_for_ipsec_that_router_sync_follows(self):
        # vpp-router-sync starts after this unit and renames the namespace interface to the
        # current WAN (PPPoE); waiting here could only time out and delay every dependent unit.
        body = '''
VPPCTL=true; IPSEC=1; HOST_CIDR=; RX_MODE=polling; MAINPID=$$
log(){ :; }; intr_fifo(){ :; }
ipsec_ns(){ echo "wait $1"; return 1; }
mkdir -p "$CONF"
{ post; echo "rc $?"; }
echo '{"ipsec": {"command": ["vpp-router-ctl", "ipsec"]}}' >"$CONF/router-sync.json"
{ post; echo "rc $?"; }
'''
        result = self.run_shell(['post'], body)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.split(), ['wait', '30', 'rc', '0', 'wait', '0', 'rc', '0'])

    def test_build_refuses_silently_disabled_stack_traces(self):
        result = self.run_shell(['build_vpp'], '''
ARCH=x86_64; VPP_TAG=v26.06; VPP_LIBDIR_REL=lib/vpp-router; JOBS=1
mkdir -p "$SRC"
cmake(){ mkdir -p "$SRC/build-vpp"; printf 'LIBUNWIND_LIB:FILEPATH=LIBUNWIND_LIB-NOTFOUND\n' >"$SRC/build-vpp/CMakeCache.txt"; }
ninja(){ echo 'should not build without unwinding' >&2; return 97; }
build_vpp
''')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('libunwind', result.stderr)
        self.assertNotIn('should not build', result.stderr)

    def test_proxy_units_can_be_generated_without_rewriting_configuration(self):
        result = self.run_shell(['write_singbox_units'], '''
UNIT_DIR="$T/units"; SINGBOX_DIR="$CONF/sing-box"; SINGBOX_UNIT=vpp-router-sing-box
mkdir -p "$UNIT_DIR" "$SINGBOX_DIR" "$PREFIX/bin"
printf 'existing entry\n' >"$SINGBOX_DIR/entry.json"
printf 'private upstream\n' >"$SINGBOX_DIR/upstream.json"
cp "$SINGBOX_DIR/entry.json" "$T/entry.before"
cp "$SINGBOX_DIR/upstream.json" "$T/upstream.before"
touch "$PREFIX/bin/vpp-proxy"; chmod +x "$PREFIX/bin/vpp-proxy"
write_singbox_units
cmp "$SINGBOX_DIR/entry.json" "$T/entry.before"
cmp "$SINGBOX_DIR/upstream.json" "$T/upstream.before"
grep -F -- "--sing-box-dir $SINGBOX_DIR --unit $SINGBOX_UNIT.service" "$UNIT_DIR/vpp-proxy.service"
grep -F -- "sing-box run -C $SINGBOX_DIR" "$UNIT_DIR/$SINGBOX_UNIT.service"
''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def run_shell(self, names, body):
        with tempfile.TemporaryDirectory() as directory:
            setup = '''
set -Eeuo pipefail
STATE="$T/state"; CONF="$T/conf"; PREFIX="$T/prefix"; SRC="$T/src"
MANIFEST="$STATE/installed-files"; OLD_PREFIX="$T/old"
LIBDIR="$PREFIX/lib/vpp-router"; DATADIR="$PREFIX/share/vpp-router"
IDS_FILE="$DATADIR/dpdk-pci-ids"; DEPS="$SRC/deps"; REPO="$T"
SERVICE=vpp-router; DNS_SERVICE=vpp-router-dnsmasq; HOST_TAP=vpp-host; HOST_LINK=tap
STARTUP="$CONF/router.conf"; DISTRO_SERVICE=vpp.service; DISTRO_MASKED="$STATE/distro-vpp-masked"
SSH_CONNECTION=; SSH_CLIENT=; NEED_MLX=0
systemctl(){ return 1; }
info(){ :; }; note(){ :; }; warn(){ :; }
die(){ echo "$*" >&2; exit 1; }
panel_wanted(){ return 1; }
'''
            if {'gen_router_vpp', 'install_gate', 'gate_lan_ipv6'} & set(names) and 'sync_wanted' not in names:
                names = ['sync_wanted'] + list(names)
            if 'gen_router_vpp' in names:
                # It pins every NIC's MAC; a body may still define its own stable_mac.
                names = ['stable_mac', 'nic_mac'] + [n for n in names if n not in ('stable_mac', 'nic_mac')]
            # Where the LAN gateway sits (bridge BVI or the one LAN interface). Only definitions;
            # a body that needs its own version defines it after these.
            names = [n for n in LAN_HELPERS if n not in names] + list(names)
            return subprocess.run(
                ['bash', '-c', setup + '\n'.join(function(n) for n in names) + '\n' + body],
                env=dict(os.environ, T=directory, LC_ALL='C'), capture_output=True, text=True)

    def test_vpp_build_includes_gate_dns_hijack_plugins(self):
        for arch in ('x86_64', 'aarch64'):
            with self.subTest(arch=arch):
                result = self.run_shell(['build_vpp'], '''
VPP_TAG=v26.06; VPP_LIBDIR_REL=lib/vpp-router; JOBS=1
mkdir -p "$SRC/vpp/src/cmake"
: >"$SRC/vpp/src/cmake/cpu.cmake"
cmake(){ printf '%s\\n' "$@"; }
ninja(){ :; }
ARCH=''' + arch + '''
build_vpp
cat "$SRC/vpp-configure.log"
''')
                self.assertEqual(result.returncode, 0, result.stderr)
                plugins = next(line.split('=', 1)[1].split(',')
                               for line in result.stdout.splitlines()
                               if line.startswith('-DVPP_PLUGINS='))
                self.assertTrue({'acl', 'abf', 'dns_intercept'}.issubset(plugins), plugins)

    def test_startup_enables_gate_dns_hijack_plugins(self):
        # Gate can be installed later, so its VPP dependencies must also be
        # available when it was not selected during the initial installation.
        for kind in ('dpdk', 'afp'):
            for gate in (0, 1):
                with self.subTest(kind=kind, gate=gate):
                    result = self.run_shell(['gen_startup'], '''
SEL=(0); N_KIND=(''' + kind + '''); N_PCI=(0000:01:00.0); V_NAME=(port0)
WORKERS=0; MEM_MB=4096; CPUS=1; IPSEC=0; UIO=vfio-pci
WANT_GATE=''' + str(gate) + '''
date(){ echo 2026-11-18T00:00:00Z; }
gen_startup
''')
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn('plugin default { disable }', result.stdout)
                    for plugin in ('acl', 'abf', 'nat_ei_context', 'dns_intercept'):
                        self.assertIn(f'plugin {plugin}_plugin.so {{ enable }}', result.stdout)

    def test_netvsc_startup_uses_vmbus_uuid_and_native_dpdk(self):
        result = self.run_shell(['gen_startup'], '''
SEL=(0); N_KIND=(netvsc); N_PCI=(00000000-0000-4000-8000-000000000001); V_NAME=(port0)
WORKERS=2; MAIN_CORE=1; MEM_MB=567; CPUS=6; IPSEC=0; UIO=vfio-pci
gen_startup
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('plugin dpdk_plugin.so { enable }', result.stdout)
        self.assertIn('  no-pci\n', result.stdout)
        self.assertIn('  iova-mode pa\n', result.stdout)
        self.assertIn('dev 00000000-0000-4000-8000-000000000001 { name port0 num-rx-queues 1 num-tx-queues 1 }', result.stdout)
        self.assertNotIn('uio-driver vfio-pci', result.stdout)
        self.assertNotIn('host-eth', result.stdout)

    def test_netvsc_offers_adaptive_with_patched_pmd(self):
        result = self.run_shell(['has_kind', 'ask_rx_mode'], '''
SEL=(0); N_KIND=(netvsc)
ask(){ printf -v "$1" '%s' 2; }
ask_rx_mode
test "$RX_MODE" = interrupt
''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_vfio_uses_noiommu_when_the_nics_have_no_iommu_group(self):
        # RK3568: the host has IOMMU groups (display, video), its PCIe NICs have none
        result = self.run_shell(['nic_iommu', 'choose_uio'], '''
IOMMU=1; SEL=(0); N_KIND=(dpdk); N_PCI=(ffff:ff:ff.7)
kmod_available(){ [ "$1" = vfio-pci ]; }
choose_uio
test "$UIO" = vfio-pci && test "$NOIOMMU" = 1 && test "$NIC_IOMMU" = 0
''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_r8169_interrupts_keep_uio_and_others_move_to_vfio(self):
        # r8169 RX interrupts use one vector, so INTx under uio_pci_generic is enough
        body = '''
SEL=(0); N_KIND=(dpdk); N_PMD=("$PMD"); UIO=uio_pci_generic; NIC_IOMMU=0; NOIOMMU=0
has_kind(){ [ "$1" = dpdk ]; }
kmod_available(){ :; }
ask(){ printf -v "$1" '%s' 2; }
ask_rx_mode
echo "$RX_MODE $UIO $NOIOMMU"
'''
        names = ['intx_rx_interrupts', 'ask_rx_mode']
        r8169 = self.run_shell(names, 'PMD=r8169\n' + body)
        self.assertEqual(r8169.returncode, 0, r8169.stderr)
        self.assertEqual(r8169.stdout.strip(), 'interrupt uio_pci_generic 0')
        other = self.run_shell(names, 'PMD=ixgbe\n' + body)
        self.assertEqual(other.returncode, 0, other.stderr)
        self.assertEqual(other.stdout.strip(), 'interrupt vfio-pci 1')

    def test_noncoherent_platform_prefers_uio_even_with_an_iommu(self):
        result = self.run_shell(['nic_iommu', 'choose_uio'], '''
IOMMU=1; SEL=(0); N_KIND=(dpdk); N_PCI=(x); RTL_PLATFORM=1
nic_iommu(){ :; }
kmod_available(){ :; }
choose_uio
echo "$UIO $NOIOMMU"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), 'uio_pci_generic 0')

    def test_missing_pci_driver_switches_to_af_packet_or_stops(self):
        body = '''
SEL=(0 1); N_KIND=(dpdk dpdk); N_IF=(eth0 eth1); N_PCI=(a b); UIO=vfio-pci
kmod_available(){ return 1; }
ask_yn(){ [ "$ANSWER" = y ]; }
check_uio_driver
echo "${N_KIND[*]}"
'''
        names = ['check_uio_driver']
        switched = self.run_shell(names, 'ANSWER=y\n' + body)
        self.assertEqual(switched.returncode, 0, switched.stderr)
        self.assertEqual(switched.stdout.strip(), 'afp afp')
        stopped = self.run_shell(names, 'ANSWER=n\n' + body)
        self.assertNotEqual(stopped.returncode, 0)
        self.assertIn('vfio-pci', stopped.stderr)
        present = self.run_shell(names, 'ANSWER=n\n' + body.replace('return 1', 'return 0'))
        self.assertEqual(present.stdout.strip(), 'dpdk dpdk')

    def test_host_dns_follows_dnsmasq(self):
        # With the default route through VPP the host resolver asks the LAN dnsmasq
        body = '''
SEL=(0); N_KIND=(dpdk); N_PCI=(a); N_IF=(eth1); V_NAME=(wan0)
MEM_MB=4000; HUGE_KB=2048; UIO=vfio-pci; NOIOMMU=0
HOST_CIDR=10.0.0.2/24; HOST_GW=; HOST_DEFAULT=1; WAN_NIC=0; WAN_VLAN=1; LAN_VLAN=1; LAN_GW=10.0.0.1
IPSEC=0; IPSEC_NS=vpp-ipsec; DNS_LISTEN=10.0.0.2
wan_l3(){ echo wan0; }; system_cpus(){ :; }
gen_env
'''
        with_dnsmasq = self.run_shell(['has_kind', 'gen_env'], 'DNSMASQ=1\n' + body)
        self.assertEqual(with_dnsmasq.returncode, 0, with_dnsmasq.stderr)
        self.assertIn('\nHOST_DNS=10.0.0.2\n', with_dnsmasq.stdout)
        self.assertIn('\nHOST_DNS_PUBLIC=\n', with_dnsmasq.stdout)
        without = self.run_shell(['has_kind', 'gen_env'], 'DNSMASQ=0\n' + body)
        self.assertIn('\nHOST_DNS=\n', without.stdout)

    def test_host_dns_points_at_dnsmasq_only_behind_gate(self):
        # Without Gate dnsmasq reads /etc/resolv.conf (systemd-resolved): pointing resolved at
        # dnsmasq would make the two ask each other, so resolved asks public DNS instead
        body = '''
mkdir -p "$CONF"; HOST_TAP=lo; HOST_DEFAULT=1; HOST_DNS_PUBLIC=9.9.9.9,119.29.29.29
systemctl(){ :; }; log(){ echo "log $*"; }
resolvectl(){ echo "resolvectl $*"; }
HOST_DNS=10.0.0.2; host_dns
echo with-gate
touch "$CONF/dnsmasq-gate.conf"
host_dns
echo no-dnsmasq
HOST_DNS=; host_dns
echo no-default-route
HOST_DEFAULT=0; host_dns
'''
        result = self.run_shell(['host_dns'], body)
        self.assertEqual(result.returncode, 0, result.stderr)
        public = 'resolvectl dns lo 9.9.9.9 119.29.29.29\nresolvectl domain lo ~.\n'
        self.assertEqual(result.stdout, public + 'with-gate\nresolvectl dns lo 10.0.0.2\nresolvectl domain lo ~.\n'
                         + 'no-dnsmasq\n' + public + 'no-default-route\n')
        # A router.env written before HOST_DNS_PUBLIC existed falls back to the default
        old = self.run_shell(['host_dns'], 'HOST_TAP=lo; HOST_DEFAULT=1; HOST_DNS=; HOST_DNS_PUBLIC=\n'
                             'systemctl(){ :; }; resolvectl(){ echo "resolvectl $*"; }\nhost_dns\n')
        self.assertEqual(old.stdout.splitlines()[0], 'resolvectl dns lo 1.1.1.1 119.29.29.29')

    def test_host_dns_is_asked_only_without_gate(self):
        body = '''
mkdir -p "$CONF"; HOST_DNS_DEFAULT=1.1.1.1,119.29.29.29; HOST_DEFAULT=1; WANT_GATE=0
gate_present(){ return 1; }
answers=(); ask(){ echo "asked [$3]"; printf -v "$1" '%s' "${answers[0]:-$3}"; answers=("${answers[@]:1}"); }
'''
        # Default, and the answer stored comma-separated
        result = self.run_shell(['ask_linux_dns'], body + 'answers=("8.8.8.8 bad" "8.8.8.8, 223.5.5.5")\nask_linux_dns; echo "=$HOST_DNS_PUBLIC"\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, '\nasked [1.1.1.1 119.29.29.29]\nasked [1.1.1.1 119.29.29.29]\n=8.8.8.8,223.5.5.5\n')
        # A rerun offers the stored value
        result = self.run_shell(['ask_linux_dns'], body + 'echo HOST_DNS_PUBLIC=9.9.9.9 >"$CONF/router.env"\nask_linux_dns; echo "=$HOST_DNS_PUBLIC"\n')
        self.assertEqual(result.stdout, '\nasked [9.9.9.9]\n=9.9.9.9\n')
        # With Gate (installed or chosen) or no default route through VPP nothing is asked
        for change in ('WANT_GATE=1', 'gate_present(){ :; }', 'HOST_DEFAULT=0'):
            with self.subTest(change=change):
                result = self.run_shell(['ask_linux_dns'], body + change + '\nask_linux_dns; echo "=$HOST_DNS_PUBLIC"\n')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, '=1.1.1.1,119.29.29.29\n')

    def test_netvsc_reserves_hugepages(self):
        result = self.run_shell(['has_kind', 'gen_env'], '''
SEL=(0); N_KIND=(netvsc); N_PCI=(test-uuid); N_IF=(eth1); V_NAME=(port0)
MEM_MB=567; HUGE_KB=2048; UIO=vfio-pci; NOIOMMU=0
HOST_CIDR=; HOST_GW=; HOST_DEFAULT=0; WAN_NIC=0; WAN_VLAN=1; LAN_VLAN=1; LAN_GW=10.0.0.1
IPSEC=0; IPSEC_NS=vpp-ipsec
wan_l3(){ echo port0; }; system_cpus(){ :; }
gen_env
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('HUGEPAGES=128', result.stdout)
        self.assertIn('wan test-uuid eth1 netvsc port0', result.stdout)

    def test_netvsc_post_applies_adaptive(self):
        result = self.run_shell(['set_interrupt'], '''
NICS=('wan test-uuid eth2 netvsc wan0'); VPPCTL=fake_vppctl
log(){ :; }
fake_vppctl(){
 if [ "$1" = set ]; then printf '%s\\n' "$*" >>"$T/calls";
 else printf '  wan0 queue 0 (adaptive)\\n'; fi
}
set_interrupt
grep -x 'set interface rx-mode wan0 adaptive' "$T/calls"
''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_netvsc_original_state_is_separate_and_not_overwritten(self):
        result = self.run_shell(['record_orig'], '''
SEL=(0); N_KIND=(netvsc); N_PCI=(test-uuid); N_IF=(eth1)
cat(){ echo '(null)'; }
record_orig
cat(){ echo uio_hv_generic; }
record_orig
test ! -s "$STATE/nics.orig"
grep -x 'test-uuid hv_netvsc eth1 -' "$STATE/nics.vmbus.orig"
test "$(wc -l <"$STATE/nics.vmbus.orig")" -eq 1
''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_netvsc_prep_uses_vmbus_not_pci_binding(self):
        result = self.run_shell(['prep'], '''
NICS=('wan test-uuid eth0 netvsc port0'); HUGEPAGES=0; IPSEC=0
UIO=vfio-pci; NOIOMMU=1
has_kind(){ [ "$1" = netvsc ]; }
modprobe(){ echo "modprobe $*"; }
ip(){ echo "ip $*"; }
nm_managed(){ :; }
bind(){ echo 'unexpected PCI bind' >&2; return 1; }
bind_vmbus(){ echo "vmbus $*"; }
prep
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('modprobe uio_hv_generic', result.stdout)
        self.assertIn('vmbus test-uuid uio_hv_generic', result.stdout)
        self.assertNotIn('modprobe vfio-pci', result.stdout)

    def test_optional_plugins_are_built_and_enabled(self):
        result = self.run_shell(['build_vpp', 'gen_startup'], '''
EXTRA_PLUGINS=nat66,wg_nat_order
VPP_TAG=v26.06; VPP_LIBDIR_REL=lib/vpp-router; JOBS=1; ARCH=aarch64
mkdir -p "$SRC/vpp/src/cmake"
: >"$SRC/vpp/src/cmake/cpu.cmake"
cmake(){ printf '%s\\n' "$@"; }; ninja(){ :; }
build_vpp
cat "$SRC/vpp-configure.log"
SEL=(0); N_KIND=(dpdk); N_PCI=(0000:01:00.0); V_NAME=(port0)
WORKERS=0; MEM_MB=4096; CPUS=1; IPSEC=0; UIO=vfio-pci
gen_startup
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        plugins = next(line.split('=', 1)[1].split(',')
                       for line in result.stdout.splitlines()
                       if line.startswith('-DVPP_PLUGINS='))
        for plugin in ('nat66', 'nat_ei_context', 'wg_nat_order', 'dns_intercept'):
            self.assertIn(plugin, plugins)
            self.assertIn(f'plugin {plugin}_plugin.so {{ enable }}', result.stdout)

    def test_noncoherent_platform_disables_scatter_only_when_selected(self):
        for selected in (0, 1):
            result = self.run_shell(['gen_startup'], '''
SEL=(0); N_KIND=(dpdk); N_PCI=(0000:01:00.0); V_NAME=(wan0)
WORKERS=0; MEM_MB=4096; CPUS=1; IPSEC=0; UIO=uio_pci_generic
RTL_PLATFORM='''+str(selected)+'''
gen_startup
''')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual('  no-multi-seg' in result.stdout, bool(selected))

    def test_mlx4_disables_scatter_only_when_selected(self):
        for driver, expected in (('mlx4_core', True), ('mlx5_core', False)):
            result = self.run_shell(['gen_startup'], '''
SEL=(0); N_KIND=(mlx); N_IF=(-); N_PCIDRV=('''+driver+'''); N_PCI=(0000:01:00.0); V_NAME=(wan0)
WORKERS=0; MEM_MB=4096; CPUS=1; IPSEC=0; UIO=uio_pci_generic
RTL_PLATFORM=0
gen_startup
''')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual('  no-multi-seg' in result.stdout, expected)

    PORTS = 'PORT_VARS=(PANEL_PORT GATE_DNS_PORT SOCKS_PORT TPROXY_PORT FAKEDNS_PORT)\n' \
            'PANEL_PORT=9480 GATE_DNS_PORT=1053 SOCKS_PORT=1080 TPROXY_PORT=2082 FAKEDNS_PORT=5354\n'
    PORT_FUNCTIONS = ['port_label', 'valid_port', 'port_owner', 'load_ports', 'save_ports']

    def test_ports_come_from_the_environment_then_the_last_install(self):
        result = self.run_shell(self.PORT_FUNCTIONS, self.PORTS + '''
mkdir -p "$STATE"
printf 'PANEL_PORT=8443\\nSOCKS_PORT=01081\\nBOGUS=1\\nFAKEDNS_PORT=53\\n' >"$STATE/ports"
VPP_TPROXY_PORT=12082 load_ports
echo "$PANEL_PORT $GATE_DNS_PORT $SOCKS_PORT $TPROXY_PORT $FAKEDNS_PORT"
save_ports; cat "$STATE/ports"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        self.assertEqual(lines[0], '8443 1053 1081 12082 5354')
        self.assertEqual(lines[1:], ['PANEL_PORT=8443', 'GATE_DNS_PORT=1053', 'SOCKS_PORT=1081',
                                     'TPROXY_PORT=12082', 'FAKEDNS_PORT=5354'])

    def test_bad_or_shared_ports_stop_the_install(self):
        for env, message in (('VPP_PANEL_PORT=53', '不是可用的端口'), ('VPP_PANEL_PORT=70000', '不是可用的端口'),
                             ('VPP_SOCKS_PORT=2082', '都用了端口 2082')):
            with self.subTest(env=env):
                result = self.run_shell(self.PORT_FUNCTIONS, self.PORTS + f'''
die(){{ echo "$*" >&2; exit 3; }}
{env} load_ports
''')
                self.assertEqual(result.returncode, 3)
                self.assertIn(message, result.stderr)

    def test_multiport_trunk_uses_installer_names_and_bridges_both_lan_ports(self):
        result = self.run_shell(['wan_if', 'ipsec_wan_name', 'gen_router_vpp'], '''
SEL=(0 1); LAN=(1); N_KIND=(dpdk dpdk); V_NAME=(wan0 lan0)
WAN_NIC=0; SINGLE=0; WAN_TRUNK=1; WAN_VLAN=100; LAN_VLAN=1
LAN_CIDR=10.61.20.1/24; HOST_CIDR=10.61.20.2/24
WAN_MODE=static; WAN_CIDR=10.61.10.2/24; WAN_GW=10.61.10.1
IPSEC=0; HOST_TAP=vpp-host
stable_mac(){ echo 02:00:00:00:00:01; }
wan_if
ipsec_wan_name
gen_router_vpp
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.stdout.startswith('wan0.100\nwan0.100\n'))
        for line in ('create sub-interface wan0 100 dot1q 100 exact-match',
                     'set interface l2 bridge wan0 1', 'set interface l2 bridge lan0 1',
                     'set interface l2 bridge tap0 1', 'set interface ip address wan0.100 10.61.10.2/24'):
            self.assertIn(line, result.stdout)

    def test_nat_mode_picks_the_plugin_and_its_commands(self):
        body = '''
SEL=(0); LAN=(); N_KIND=(afp); N_IF=(eth0); V_NAME=(host-eth0); N_PCI=(0000:01:00.0)
WAN_NIC=0; SINGLE=1; WAN_VLAN=100; LAN_VLAN=1
LAN_CIDR=10.61.30.1/24; HOST_CIDR=; WAN_MODE=dhcp; IPV6_PD=0
IPSEC=1; IPSEC_TAP_ID=2082; IPSEC_NS=vpp-ipsec
WORKERS=0; MEM_MB=4096; CPUS=1; UIO=vfio-pci
stable_mac(){ echo 02:00:00:00:00:01; }
date(){ echo 2026-11-24T00:00:00Z; }
NAT_MODE=@MODE@
gen_startup
gen_router_vpp
'''
        names = ['nat44', 'gen_ipsec_vpp', 'gen_startup', 'gen_router_vpp']
        ed = self.run_shell(names, body.replace('@MODE@', 'ed'))
        self.assertEqual(ed.returncode, 0, ed.stderr)
        self.assertIn('plugin nat_plugin.so { enable }', ed.stdout)
        self.assertNotIn('nat44_ei_plugin.so', ed.stdout)
        for line in ('nat44 plugin enable sessions 65536', 'set nat timeout tcp-established 1800 tcp-transitory 120',
                     'nat44 add interface address host-eth0.100', 'set interface nat44 out host-eth0.100 output-feature',
                     'nat44 add identity mapping external host-eth0.100 udp 4500'):
            self.assertIn(line + '\n', ed.stdout)
        self.assertNotIn('nat44 ei', ed.stdout)
        ei = self.run_shell(names, body.replace('@MODE@', 'ei'))
        self.assertEqual(ei.returncode, 0, ei.stderr)
        self.assertIn('plugin nat44_ei_plugin.so { enable }', ei.stdout)
        self.assertNotIn('nat_plugin.so', ei.stdout)
        for line in ('nat44 ei plugin enable sessions 65536 users 4096 user-sessions 16384',
                     'set nat44 ei timeout tcp-established 1800 tcp-transitory 120',
                     'set interface nat44 ei out host-eth0.100 output-feature',
                     'nat44 ei add identity mapping external host-eth0.100 udp 500'):
            self.assertIn(line + '\n', ei.stdout)

    def test_nat_mode_defaults_to_the_installed_plugin(self):
        body = '''
ask(){ printf -v "$1" '%s' "$3"; }
mkdir -p "$CONF"
@CONF@
ask_nat_mode
echo "mode=$NAT_MODE"
'''
        for conf, mode in (('', 'ei'),
                           ("printf 'plugins {\n  plugin nat44_ei_plugin.so { enable }\n}\n' >\"$STARTUP\"", 'ei'),
                           ("printf 'plugins {\n  plugin nat_plugin.so { enable }\n}\n' >\"$STARTUP\"", 'ed')):
            with self.subTest(mode=mode, conf=conf):
                result = self.run_shell(['startup_nat_mode', 'ask_nat_mode'], body.replace('@CONF@', conf))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('mode=' + mode, result.stdout)

    def test_hairpin_line_follows_the_answer_and_the_nat_mode(self):
        body = '''
SEL=(0); LAN=(); N_KIND=(afp); N_IF=(eth0); V_NAME=(host-eth0); N_PCI=(0000:01:00.0)
WAN_NIC=0; SINGLE=1; WAN_VLAN=100; LAN_VLAN=1
LAN_CIDR=10.61.30.1/24; HOST_CIDR=; WAN_MODE=dhcp; IPV6_PD=0; IPSEC=0
stable_mac(){ echo 02:00:00:00:00:01; }
NAT_MODE=@MODE@; HAIRPIN=@HAIRPIN@
gen_router_vpp
'''
        names = ['nat44', 'gen_router_vpp']
        # One NIC and no Linux TAP: the gateway, and so hairpinning, is on the NIC itself.
        for mode, line in (('ei', 'set interface nat44 ei hairpinning host-eth0'), ('ed', 'set interface nat44 hairpinning host-eth0')):
            with self.subTest(mode=mode):
                on = self.run_shell(names, body.replace('@MODE@', mode).replace('@HAIRPIN@', '1'))
                self.assertEqual(on.returncode, 0, on.stderr)
                self.assertIn('output-feature\n# NAT 回流：局域网用 WAN 地址访问端口转发时转回局域网\n' + line + '\n', on.stdout)
                off = self.run_shell(names, body.replace('@MODE@', mode).replace('@HAIRPIN@', '0'))
                self.assertEqual(off.returncode, 0, off.stderr)
                self.assertNotIn('hairpinning', off.stdout)

    def test_hairpin_defaults_to_the_last_router_vpp_and_needs_the_command(self):
        body = '''
ask_yn(){ [ "$2" = y ]; }
mkdir -p "$CONF" "$LIBDIR/vpp_plugins"
MODE=@INSTALL@; NAT_MODE=ei
@CONF@
@PLUGIN@
ask_hairpin
echo "hairpin=$HAIRPIN"
'''
        line = "printf 'set int nat44 ei hairpinning loop0\\n' >\"$CONF/router.vpp\""
        plugin = "printf 'x set interface nat44 ei hairpinning y' >\"$LIBDIR/vpp_plugins/nat44_ei_plugin.so\""
        for install, conf, so, want in (('install', '', '', '0'), ('install', line, '', '1'),
                                        ('config', line, plugin, '1'), ('config', line, '', '0'),
                                        ('config', '', plugin, '0')):
            with self.subTest(install=install, conf=conf, so=so):
                result = self.run_shell(['router_hairpin', 'hairpin_supported', 'ask_hairpin'],
                                        body.replace('@INSTALL@', install).replace('@CONF@', conf).replace('@PLUGIN@', so))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('hairpin=' + want, result.stdout)

    def test_ipv6_pd_configuration_uses_selected_wan(self):
        body = '''
SEL=(0); LAN=(); N_KIND=(afp); N_IF=(eth0); V_NAME=(host-eth0)
WAN_NIC=0; SINGLE=1; WAN_VLAN=100; LAN_VLAN=1
LAN_CIDR=10.61.30.1/24; HOST_CIDR=; WAN_MODE=dhcp; IPSEC=0
stable_mac(){ echo 02:00:00:00:00:01; }
IPV6_PD=1; gen_router_vpp
'''
        result = self.run_shell(['gen_router_vpp'], body)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('dhcp6 pd client host-eth0.100 prefix group wan-pd', result.stdout)
        self.assertIn('set ip6 address host-eth0 prefix group wan-pd ::1/64', result.stdout)
        self.assertLess(result.stdout.index('enable ip6 interface host-eth0\n'), result.stdout.index('ip6 nd host-eth0 ra-interval 10 7'))
        self.assertIn('ip6 nd address autoconfig host-eth0.100 default-route', result.stdout)
        disabled = self.run_shell(['gen_router_vpp'], body.replace('IPV6_PD=1', 'IPV6_PD=0'))
        self.assertEqual(disabled.returncode, 0, disabled.stderr)
        self.assertNotIn('dhcp6 pd client', disabled.stdout)

    def test_router_vpp_shortens_the_file_poll_busy_window(self):
        body = '''
SEL=(0); LAN=(); N_KIND=(afp); N_IF=(eth0); V_NAME=(host-eth0)
WAN_NIC=0; SINGLE=1; WAN_VLAN=100; LAN_VLAN=1
LAN_CIDR=10.61.30.1/24; HOST_CIDR=; WAN_MODE=dhcp; IPV6_PD=0; IPSEC=0
stable_mac(){ echo 02:00:00:00:00:01; }
gen_router_vpp
'''
        result = self.run_shell(['gen_router_vpp'], body)
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        self.assertEqual(lines.count('set file-poll busy-loops 16'), 1)
        self.assertLess(lines.index('set file-poll busy-loops 16'), lines.index('create host-interface name eth0'))

    def test_host_tap_is_a_gso_tap_only_with_the_sync_service(self):
        # vpp-router-sync gives the other interfaces feature gso; without it a GSO TAP's
        # 64 KiB segments would leave VPP uncut.
        body = '''
SEL=(0); LAN=(); N_KIND=(afp); N_IF=(eth0); V_NAME=(host-eth0)
WAN_NIC=0; SINGLE=1; WAN_VLAN=100; LAN_VLAN=1
LAN_CIDR=10.61.30.1/24; HOST_CIDR=10.61.30.2/24; WAN_MODE=dhcp; IPSEC=0
stable_mac(){ echo 02:00:00:00:00:01; }
IPV6_PD=@PD@; gen_router_vpp
'''
        for pd, gso in (('1', True), ('0', False)):
            with self.subTest(ipv6_pd=pd):
                result = self.run_shell(['gen_router_vpp'], body.replace('@PD@', pd))
                self.assertEqual(result.returncode, 0, result.stderr)
                line = [x for x in result.stdout.splitlines() if x.startswith('create tap id 0 ')]
                self.assertEqual(len(line), 1, result.stdout)
                self.assertEqual(line[0].endswith(' gso gro-coalesce'), gso, line[0])
        self.assertIn("config['gso'] = dict(config.get('gso') or {}, enabled=True)", SOURCE)

    def test_one_lan_interface_and_a_linux_nic_need_no_bridge(self):
        # Linux on its own NIC and one VPP LAN interface: the gateway goes on that interface,
        # with no bridge, BVI, TAP or promiscuous mode, and keeps the old BVI link-local address.
        body = '''
SEL=(0); LAN=(); N_KIND=(dpdk); N_IF=(eth0); V_NAME=(wan0)
WAN_NIC=0; SINGLE=1; WAN_VLAN=100; LAN_VLAN=1
LAN_CIDR=10.61.30.1/24; HOST_LINK=nic; HOST_TAP=eth1; HOST_CIDR=10.61.30.2/24
WAN_MODE=dhcp; IPSEC=0; IPV6_PD=1; LAN_ULA=fd12:3456:789a::/64; NAT_MODE=ei; HAIRPIN=1
stable_mac(){ echo 02:00:00:00:00:01; }
printf 'create loopback interface mac 3a:c1:2e:5b:6a:e2 instance 0\\n' >"$T/old.vpp"
LAN_LL=$(pinned_lan_ll "$T/old.vpp"); echo "ll $LAN_LL lan $(lan_if)"
gen_router_vpp >"$T/new.vpp"; cat "$T/new.vpp"
echo "kept $(pinned_lan_ll "$T/new.vpp")"
'''
        result = self.run_shell(['nat44', 'pinned_loop_mac', 'gen_router_vpp'], body)
        self.assertEqual(result.returncode, 0, result.stderr)
        out = result.stdout
        self.assertIn('ll fe80::38c1:2eff:fe5b:6ae2 lan wan0\n', out)
        for absent in ('bridge', 'loopback', 'create tap', 'promiscuous', 'loop0'):
            self.assertNotIn(absent, out.split('\n', 1)[1].replace('kept ', ''))
        self.assertIn('set interface ip address wan0 10.61.30.1/24', out)
        self.assertLess(out.index('enable ip6 interface wan0\n'),
                        out.index('set interface ip address wan0 fe80::38c1:2eff:fe5b:6ae2/128'))
        self.assertEqual(out.count('set interface ip address wan0 fe80::'), 1)
        self.assertIn('set ip6 address wan0 prefix group wan-pd ::1/64', out)
        self.assertIn('ip6 nd wan0 prefix fd12:3456:789a::/64 infinite', out)
        self.assertIn('set interface nat44 ei hairpinning wan0', out)
        self.assertIn('kept fe80::38c1:2eff:fe5b:6ae2', out)

    def test_site_bridge_on_a_nic_subinterface_turns_on_promiscuous_mode(self):
        # The LAN gateway sits directly on wan0, but a site file bridges wan0.10 with a TAP:
        # frames for the MACs behind the bridge must reach VPP. TAPs, loops and BVIs need nothing.
        body = '''
SEL=(0); LAN=(); N_KIND=(dpdk); N_IF=(eth0); V_NAME=(wan0)
WAN_NIC=0; SINGLE=1; WAN_VLAN=100; LAN_VLAN=1
LAN_CIDR=10.61.30.1/24; HOST_LINK=nic; HOST_TAP=eth1; HOST_CIDR=10.61.30.2/24
WAN_MODE=dhcp; IPSEC=0; IPV6_PD=0; NAT_MODE=ei
stable_mac(){ echo 02:00:00:00:00:01; }
cat >"$T/site.vpp" <<'SITE'
create bridge-domain 10
set interface l2 bridge loop10 10 bvi
create sub-interface wan0 10 dot1q 10 exact-match
set int l2 bridge wan0.10 10
set interface l2 bridge tap2010 10
SITE
SITE_BRIDGED=$(site_bridged_nics "exec $T/site.vpp
exec $T/missing.vpp"); echo "site [$(echo $SITE_BRIDGED)]"
gen_router_vpp; echo ---
SITE_BRIDGED=; gen_router_vpp
'''
        result = self.run_shell(['nat44', 'site_bridged_nics', 'gen_router_vpp'], body)
        self.assertEqual(result.returncode, 0, result.stderr)
        with_site, without = result.stdout.split('---\n')
        # The BVI is left out; the TAP is listed but is not one of the installer's NICs.
        self.assertTrue(with_site.startswith('site [tap2010 wan0]\n'), result.stdout)
        self.assertEqual(with_site.count('set interface promiscuous on wan0\n'), 1)
        self.assertNotIn('promiscuous on tap2010', with_site)
        self.assertNotIn('promiscuous on loop10', with_site)
        self.assertNotIn('promiscuous', without)

    def test_lan_bridge_stays_for_a_tap_or_several_lan_interfaces(self):
        cases = {
            'SINGLE=1; LAN=(); HOST_LINK=tap; HOST_CIDR=10.61.30.2/24': 'loop0',
            'SINGLE=1; LAN=(); HOST_LINK=nic; HOST_CIDR=10.61.30.2/24': 'wan0',
            'SINGLE=1; LAN=(); HOST_LINK=tap; HOST_CIDR=': 'wan0',
            'SINGLE=1; LAN=(); LAN_VLAN=20; HOST_LINK=nic; HOST_CIDR=': 'wan0.20',
            'SINGLE=0; LAN=(1); HOST_LINK=nic; HOST_CIDR=10.61.30.2/24': 'lan0',
            'SINGLE=0; LAN=(1 2); HOST_LINK=nic; HOST_CIDR=10.61.30.2/24': 'loop0',
            'SINGLE=0; LAN=(1); WAN_TRUNK=1; HOST_LINK=nic; HOST_CIDR=': 'loop0',
        }
        for setup, expected in cases.items():
            with self.subTest(setup=setup):
                result = self.run_shell([], '''
V_NAME=(wan0 lan0 lan1); WAN_NIC=0; WAN_TRUNK=0; LAN_VLAN=1
''' + setup + '''
lan_if
''')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), expected)
        # Before the NICs are named (the summary) and with no VPP LAN interface, still loop0.
        result = self.run_shell([], 'SINGLE=0; LAN=(); HOST_LINK=tap; HOST_CIDR=10.61.30.2/24; lan_if')
        self.assertEqual(result.stdout.strip(), 'loop0', result.stderr)

    def test_renamed_lan_interfaces_follow_into_gate_and_the_firewall(self):
        body = '''
GATE_CONFIG="$T/egress-gate.json"; GATE_UNIT=vpp-egress-gate.service
systemctl(){ :; }
lan_if(){ echo wan0; }
PREV_LAN_IF=loop0; PREV_HOST_TAP=vpp-host; HOST_LINK=nic; HOST_TAP=eth1; HOST_CIDR=10.61.30.2/24
printf '{"upstream": ["10.61.30.2", 53], "lan_prefixes": ["10.61.30.0/24"], "lan_interfaces": ["loop0"],
 "hijack_interfaces": ["vpp-host"], "hijack_vpp": [{"interface": "loop0", "via": ["10.61.30.2"]}]}' >"$GATE_CONFIG"
gate_lan_ipv6
cat "$GATE_CONFIG"; echo ---
mkdir -p "$CONF"
printf '{"lan_deny": [{"interface": "loop0", "dst": "8.8.8.8/32"}, {"interface": "lan9"}]}' >"$CONF/firewall.json"
migrate_firewall_lan
cat "$CONF/firewall.json"
'''
        result = self.run_shell(['gate_lan_ipv6', 'migrate_firewall_lan'], body)
        self.assertEqual(result.returncode, 0, result.stderr)
        import json
        gate, firewall = result.stdout.split('---\n')
        doc = json.loads(gate)
        self.assertEqual(doc['lan_interfaces'], ['wan0'])
        self.assertEqual(doc['hijack_interfaces'], ['eth1'])
        self.assertEqual(doc['hijack_vpp'][0]['interface'], 'wan0')
        rules = json.loads(firewall)['lan_deny']
        self.assertEqual([r['interface'] for r in rules], ['wan0', 'lan9'])

    def test_previous_layout_is_read_from_old_and_new_router_env(self):
        body = '''
mkdir -p "$CONF"
printf 'HOST_TAP=vpp-host\\nHOST_GW=10.61.30.1\\n' >"$CONF/router.env"
printf 'set interface ip address loop0 10.61.30.1/24\\n' >"$CONF/router.vpp"
load_prev; echo "$PREV_LAN_IF $PREV_HOST_TAP $PREV_HOST_LINK"
printf 'HOST_TAP=eth1\\nHOST_GW=10.61.30.1\\n' >"$CONF/router.env"
printf 'set interface ip address wan0 10.61.30.1/24\\n' >"$CONF/router.vpp"
load_prev; echo "$PREV_LAN_IF $PREV_HOST_TAP $PREV_HOST_LINK"
printf 'HOST_LINK=tap\\nHOST_TAP=vpp-host\\nLAN_IF=lan0\\n' >"$CONF/router.env"
load_prev; echo "$PREV_LAN_IF $PREV_HOST_TAP $PREV_HOST_LINK"
printf 'set int nat44 ei hairpinning lan0\\n' >"$T/h.vpp"; router_hairpin "$T/h.vpp" && echo hairpin
'''
        result = self.run_shell(['load_prev', 'router_hairpin'], body)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(),
                         ['loop0 vpp-host tap', 'wan0 eth1 nic', 'lan0 vpp-host tap', 'hairpin'])

    def test_lan_gateway_mac_is_kept_from_the_creating_line(self):
        # A MAC set after loop0 exists leaves IPv6 ND sending from the old one, so a fixed
        # gateway MAC lives in the create line and survives regeneration.
        body = '''
SEL=(0); LAN=(); N_KIND=(afp); N_IF=(eth0); V_NAME=(host-eth0)
WAN_NIC=0; SINGLE=1; WAN_VLAN=100; LAN_VLAN=1
LAN_CIDR=10.61.30.1/24; HOST_CIDR=10.61.30.2/24; WAN_MODE=dhcp; IPSEC=0; IPV6_PD=0
stable_mac(){ echo 02:00:00:00:00:01; }
printf 'create loopback interface mac 3A:C1:2E:5B:6A:E2 instance 0\\ncreate loopback interface mac 02:00:00:00:00:99 instance 1\\n' >"$T/old.vpp"
LOOP_MAC=$(pinned_loop_mac "$T/old.vpp"); echo "pinned $LOOP_MAC"
gen_router_vpp | grep '^create loopback'
LOOP_MAC=$(pinned_loop_mac "$T/missing.vpp"); gen_router_vpp | grep '^create loopback'
LOOP_MAC=01:00:5e:00:00:01; gen_router_vpp | grep '^create loopback'
'''
        result = self.run_shell(['pinned_loop_mac', 'gen_router_vpp'], body)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            'pinned 3A:C1:2E:5B:6A:E2',
            'create loopback interface mac 3a:c1:2e:5b:6a:e2 instance 0',
            'create loopback interface mac 02:00:00:00:00:01 instance 0',
            'create loopback interface mac 02:00:00:00:00:01 instance 0'])

    def test_ipv6_pd_over_pppoe_has_no_ethernet_only_nd_lines(self):
        # VPP refuses "ip6 nd <PPPoX> ra-suppress" and stops the startup file at the first
        # failing line; RAs are not handled on PPPoX, so the plugin installs ::/0 itself.
        body = '''
SEL=(0); LAN=(); N_KIND=(afp); N_IF=(eth0); V_NAME=(host-eth0)
WAN_NIC=0; SINGLE=1; WAN_VLAN=100; LAN_VLAN=1
LAN_CIDR=10.61.30.1/24; HOST_CIDR=; WAN_MODE=pppoe; IPSEC=0
PPPOE_IF=pppoe0; PPPOE_USER=user; PPPOE_PASS=secret; STATE=/var/lib/vpp-router
stable_mac(){ echo 02:00:00:00:00:01; }
IPV6_PD=1; gen_router_vpp
'''
        result = self.run_shell(['gen_router_vpp', 'wan_l3'], body)
        self.assertEqual(result.returncode, 0, result.stderr)
        create = [line for line in result.stdout.splitlines() if line.startswith('create pppoe client ')]
        self.assertEqual(len(create), 1, result.stdout)
        self.assertTrue(create[0].endswith(' use-peer-dns add-default-route4 add-default-route6'
                                          ' ip4-hint-file /var/lib/vpp-router/pppoe0.ip4'), create[0])
        self.assertNotIn('ip6 nd pppoe0', result.stdout)
        self.assertNotIn('autoconfig pppoe0', result.stdout)
        self.assertNotIn('autoconfig host-eth0.100', result.stdout)
        self.assertIn('enable ip6 interface pppoe0', result.stdout)
        self.assertIn('dhcp6 pd client pppoe0 prefix group wan-pd', result.stdout)
        self.assertLess(result.stdout.index(create[0]), result.stdout.index('dhcp6 pd client pppoe0'))
        self.assertIn('set ip6 address host-eth0 prefix group wan-pd ::1/64', result.stdout)
        disabled = self.run_shell(['gen_router_vpp', 'wan_l3'], body.replace('IPV6_PD=1', 'IPV6_PD=0'))
        self.assertEqual(disabled.returncode, 0, disabled.stderr)
        self.assertIn(' use-peer-dns add-default-route4 ip4-hint-file /var/lib/vpp-router/pppoe0.ip4\n', disabled.stdout)
        self.assertNotIn('add-default-route6', disabled.stdout)
        self.assertNotIn('dhcp6 pd client', disabled.stdout)
        # The raw PADT on exit needs the kernel NIC: AF_PACKET (and mlx) keep it, DPDK does not.
        self.assertIn('create pppoe client host-eth0.100 host-uniq 1 name pppoe0 linux-ifname eth0 username', result.stdout)
        dpdk = self.run_shell(['gen_router_vpp', 'wan_l3'], body.replace(
            'N_KIND=(afp); N_IF=(eth0); V_NAME=(host-eth0)', 'N_KIND=(dpdk); N_IF=(eth0); V_NAME=(wan0)'))
        self.assertEqual(dpdk.returncode, 0, dpdk.stderr)
        self.assertIn('create pppoe client wan0.100 host-uniq 1 name pppoe0 username', dpdk.stdout)
        self.assertNotIn('linux-ifname', dpdk.stdout)

    def test_lan_macs_are_pinned_before_dhcp6_too(self):
        """VPP's DUID takes the first Ethernet interface's MAC, which may be a LAN NIC."""
        body = '''
SEL=(0 1 2); LAN=(0 2); N_KIND=(dpdk dpdk afp); N_IF=(eth0 eth1 eth2); V_NAME=(lan0 wan0 host-eth2)
N_MAC=(@MAC@ aa:bb:cc:00:44:55 -); WAN_NIC=1; SINGLE=0; WAN_TRUNK=0; WAN_VLAN=1; LAN_VLAN=1
LAN_CIDR=10.61.20.1/24; HOST_CIDR=; WAN_MODE=dhcp; IPSEC=0
stable_mac(){ echo 02:00:00:00:00:0$([ "$1" = wan ] && echo 9 || echo 1); }
IPV6_PD=1; gen_router_vpp
'''
        def run(mac, extra=''):
            result = self.run_shell(['wan_mac', 'gen_router_vpp'], extra + body.replace('@MAC@', mac))
            self.assertEqual(result.returncode, 0, result.stderr)
            return result.stdout
        out = run('AA:BB:CC:00:22:33')
        self.assertIn('set interface mac address lan0 aa:bb:cc:00:22:33', out)
        self.assertIn('set interface mac address wan0 aa:bb:cc:00:44:55', out)
        self.assertLess(out.index('set interface mac address lan0'), out.index('dhcp6 pd client'))
        self.assertNotIn('host-eth2 ', out.split('create host-interface')[0])
        self.assertNotIn('set interface mac address host-eth2', out)
        self.assertIn('set interface mac address lan0 02:00:00:00:00:01', run('-'))
        # What an earlier router.vpp pinned wins over the kernel's MAC.
        self.assertIn('set interface mac address lan0 66:fd:34:28:ca:8e',
                      run('aa:bb:cc:00:22:33', "PINNED_MACS='wan0 aa:bb:cc:00:44:55\nlan0 66:fd:34:28:ca:8e'\n"))

    def test_wan_mac_is_pinned_before_dhcp6_and_kept_across_regeneration(self):
        body = '''
SEL=(0); LAN=(); N_KIND=(dpdk); V_NAME=(port0); N_MAC=(@MAC@)
WAN_NIC=0; SINGLE=1; WAN_VLAN=100; LAN_VLAN=1
LAN_CIDR=10.61.20.1/24; HOST_CIDR=; WAN_MODE=dhcp; IPSEC=0
stable_mac(){ echo 02:00:00:00:00:0$([ "$1" = wan ] && echo 9 || echo 1); }
IPV6_PD=1; gen_router_vpp
'''
        def run(mac, extra=''):
            result = self.run_shell(['wan_mac', 'gen_router_vpp'], extra + body.replace('@MAC@', mac))
            self.assertEqual(result.returncode, 0, result.stderr)
            return result.stdout
        out = run('AA:BB:CC:00:11:22')
        self.assertIn('set interface mac address port0 aa:bb:cc:00:11:22', out)
        self.assertLess(out.index('set interface mac address port0'), out.index('dhcp6 pd client port0.100'))
        # Unknown (already bound to DPDK) or multicast: a per-machine stable MAC.
        for mac in ('-', '01:00:5e:00:00:01', '00:00:00:00:00:00'):
            self.assertIn('set interface mac address port0 02:00:00:00:00:09', run(mac))
        # A value pinned by an earlier router.vpp wins.
        self.assertIn('set interface mac address port0 66:fd:34:28:ca:8e',
                      run('aa:bb:cc:00:11:22', 'WAN_MAC=66:fd:34:28:ca:8e\n'))
        afp = self.run_shell(['wan_mac', 'gen_router_vpp'], body.replace('N_KIND=(dpdk); V_NAME=(port0)', 'N_KIND=(afp); N_IF=(eth0); V_NAME=(host-eth0)').replace('@MAC@', '-'))
        self.assertNotIn('set interface mac address', afp.stdout)
        netvsc = self.run_shell(['wan_mac', 'gen_router_vpp'], body.replace('N_KIND=(dpdk)', 'N_KIND=(netvsc)').replace('@MAC@', '00:15:5d:02:c7:03'))
        self.assertEqual(netvsc.returncode, 0, netvsc.stderr)
        self.assertNotIn('set interface mac address port0', netvsc.stdout)
        self.assertIn('set dhcp client intfc port0.100', netvsc.stdout)

    def test_pinned_wan_mac_reads_previous_router_vpp(self):
        result = self.run_shell(['pinned_wan_mac'], '''
V_NAME=(wan0); WAN_NIC=0
f=$(mktemp)
printf 'set interface mac address wan01 11:11:11:11:11:11\\nset interface mac address wan0 66:fd:34:28:ca:8e\\n' >"$f"
pinned_wan_mac "$f"; pinned_wan_mac /nonexistent; echo end
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, '66:fd:34:28:ca:8e\nend\n')

    def test_lan_ula_is_set_and_advertised(self):
        body = '''
SEL=(0); LAN=(); N_KIND=(afp); N_IF=(eth0); V_NAME=(host-eth0)
WAN_NIC=0; SINGLE=1; WAN_VLAN=100; LAN_VLAN=1
LAN_CIDR=10.61.30.1/24; HOST_CIDR=; WAN_MODE=dhcp; IPSEC=0
stable_mac(){ echo 02:00:00:00:00:01; }
LAN_ULA=fd12:3456:789a::/64; IPV6_PD=0; gen_router_vpp
'''
        alone = self.run_shell(['gen_router_vpp'], body)
        self.assertEqual(alone.returncode, 0, alone.stderr)
        out = alone.stdout
        self.assertIn('set interface ip address host-eth0 fd12:3456:789a::1/64', out)
        # VPP does not advertise an address's prefix by itself.
        self.assertIn('ip6 nd host-eth0 prefix fd12:3456:789a::/64 infinite', out)
        self.assertLess(out.index('enable ip6 interface host-eth0\n'), out.index('set interface ip address host-eth0 fd12'))
        self.assertIn('ip6 nd host-eth0 ra-interval 10 7', out)
        self.assertNotIn('dhcp6 pd client', out)
        # With the delegation, the LAN interface is set up once.
        both = self.run_shell(['gen_router_vpp'], body.replace('IPV6_PD=0', 'IPV6_PD=1'))
        self.assertEqual(both.returncode, 0, both.stderr)
        self.assertEqual(both.stdout.count('enable ip6 interface host-eth0\n'), 1)
        self.assertEqual(both.stdout.count('ip6 nd host-eth0 ra-interval'), 1)
        self.assertIn('set ip6 address host-eth0 prefix group wan-pd ::1/64', both.stdout)
        self.assertIn('ip6 nd host-eth0 prefix fd12:3456:789a::/64 infinite', both.stdout)
        none = self.run_shell(['gen_router_vpp'], body.replace('LAN_ULA=fd12:3456:789a::/64', 'LAN_ULA='))
        self.assertNotIn('fd12', none.stdout)
        self.assertNotIn('ip6', none.stdout)

    def test_lan_ula_is_generated_once_and_kept(self):
        body = '''
ask_yn(){ return 0; }
mkdir -p "$CONF"
ask_lan_ula; echo "first $LAN_ULA"
printf 'set interface ip address loop0 10.61.30.1/24\nset interface ip address loop0 fdab:c65c:8cbc::1/64\n' >"$CONF/router.vpp"
ask_lan_ula; echo "kept $LAN_ULA"
ask_yn(){ return 1; }
ask_lan_ula; echo "declined [$LAN_ULA]"
'''
        result = self.run_shell(['ask_lan_ula'], body)
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = dict(line.split(' ', 1) for line in result.stdout.splitlines())
        import ipaddress
        first = ipaddress.ip_network(lines['first'])
        self.assertEqual((first.prefixlen, str(first)[:2]), (64, 'fd'))
        self.assertTrue(first.subnet_of(ipaddress.ip_network('fd00::/8')))
        self.assertEqual(lines['kept'], 'fdab:c65c:8cbc::/64')
        self.assertEqual(lines['declined'], '[]')

    def test_lan_ula_installs_host_slaac_sysctls(self):
        result = self.run_shell(['gen_ipv6_sysctl'], '''
IPV6_PD=0; LAN_ULA=fd12:3456:789a::/64; gen_ipv6_sysctl
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('net.ipv6.conf.vpp-host.accept_ra = 2', result.stdout)

    def test_existing_gate_config_gets_the_lan_ipv6(self):
        body = '''
GATE_CONFIG="$T/egress-gate.json"; GATE_UNIT=vpp-egress-gate.service
note(){ echo "note $*"; }
systemctl(){ echo "systemctl $*"; }
printf '{"upstream": ["10.61.20.2", 53], "lan_prefixes": ["10.61.30.0/24"], "routes": []}' >"$GATE_CONFIG"
chmod 640 "$GATE_CONFIG"
LAN_ULA=fd12:3456:789a::/64; gate_lan_ipv6
cat "$GATE_CONFIG"; stat -c %a "$GATE_CONFIG"
echo ---
gate_lan_ipv6
'''
        result = self.run_shell(['gate_lan_ipv6'], body)
        self.assertEqual(result.returncode, 0, result.stderr)
        first, second = result.stdout.split('---\n')
        import json
        doc = json.loads(first[first.index('{'):first.rindex('}') + 1])
        self.assertEqual(doc['lan_prefixes'], ['10.61.30.0/24', 'fd12:3456:789a::/64'])
        self.assertEqual(doc['lan_interfaces'], ['loop0'])
        self.assertNotIn('proxy_gso', doc)
        self.assertIn('systemctl try-restart vpp-egress-gate.service', first)
        self.assertIn('\n640\n', first)
        # Nothing more to add: nothing written, Gate left alone.
        self.assertEqual(second, '')
        # With vpp-router-sync the TPROXY device becomes a GSO TAP; a value written stays.
        result = self.run_shell(['gate_lan_ipv6'], body.replace('LAN_ULA=fd12', 'IPV6_PD=1; LAN_ULA=fd12'))
        first = result.stdout.split('---\n')[0]
        self.assertTrue(json.loads(first[first.index('{'):first.rindex('}') + 1])['proxy_gso'])
        written = body.replace('"routes": []}', '"routes": [], "proxy_gso": false}').replace('LAN_ULA=fd12', 'IPV6_PD=1; LAN_ULA=fd12')
        result = self.run_shell(['gate_lan_ipv6'], written)
        first = result.stdout.split('---\n')[0]
        self.assertFalse(json.loads(first[first.index('{'):first.rindex('}') + 1])['proxy_gso'])

    def test_ipv6_pd_installs_host_slaac_sysctls(self):
        result = self.run_shell(['gen_ipv6_sysctl'], '''
IPV6_PD=1; gen_ipv6_sysctl
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('net.ipv6.conf.vpp-host.accept_ra = 2', result.stdout)
        self.assertIn('net.ipv6.conf.vpp-host.autoconf = 1', result.stdout)
        # Images that disable IPv6 everywhere (Armbian's sysctl.conf): the TAP inherits default.
        self.assertIn('net.ipv6.conf.vpp-host.disable_ipv6 = 0', result.stdout)

        disabled = self.run_shell(['gen_ipv6_sysctl'], '''
IPV6_PD=0; gen_ipv6_sysctl
''')
        self.assertEqual(disabled.returncode, 0, disabled.stderr)
        self.assertEqual(disabled.stdout, '')

        self.assertIn('sysctl -qw "net.ipv6.conf.$HOST_TAP.disable_ipv6=0"', SOURCE)
        self.assertIn('"net.ipv6.conf.$HOST_TAP.accept_ra=2"', SOURCE)
        self.assertIn('"net.ipv6.conf.$HOST_TAP.autoconf=1"', SOURCE)

    def test_fresh_install_creates_manifest_parent(self):
        result = self.run_shell(['check_prefix', 'manifest_has', 'panel_tools', 'install_vpp'], '''
PANEL_TOOLS=(vpp-monitor vpp-interfaces vpp-wireguard vpp-firewall vpp-system)
WANT_GATE=0; WANT_SINGBOX=0
gate_present(){ return 1; }
mkdir -p "$SRC/vpp/src/vpp-api/python/vpp_papi"
mkdir -p "$SRC/tools-bin"
for tool in "${PANEL_TOOLS[@]}"; do touch "$SRC/tools-bin/$tool"; done
python_dir(){ echo "$PREFIX/lib/python3/site-packages"; }
cmake(){
    mkdir -p "$DESTDIR$PREFIX/bin" "$DESTDIR$LIBDIR/vpp_plugins"
    touch "$DESTDIR$PREFIX/bin/vpp" "$DESTDIR$PREFIX/bin/vppctl" "$DESTDIR$LIBDIR/vpp_plugins/dpdk_plugin.so"
    chmod +x "$DESTDIR$PREFIX/bin/"*
}
write_ctl(){ :; }; prepare_reconfigure(){ :; }; remove_old_prefix(){ :; }
prune_private_dirs(){ :; }; tar(){ :; }; ldd(){ :; }; git(){ :; }
install_vpp
test -s "$MANIFEST"
for tool in "${PANEL_TOOLS[@]}"; do
    grep -qxF "$PREFIX/bin/$tool" "$MANIFEST"
done
''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def check_ssh(self, device, server, old_interface='eth0', local_device=None):
        return self.run_shell(['check_management_path'], f'''
mkdir -p "$CONF"
printf '%s\\n' 'HOST_TAP=vpp-host' 'NICS=("lan - {old_interface} afp lan0")' >"$CONF/router.env"
SSH_CONNECTION='10.61.30.10 12345 {server} 22'
systemctl(){{ return 0; }}
ip(){{
    if [ "$1" = route ]; then echo '10.61.30.10 dev {device} src {server}';
    else echo '2: {local_device or device} inet {server}/24'; fi
}}
check_management_path
''')

    def test_ssh_over_tap_is_rejected_before_stop(self):
        result = self.check_ssh('vpp-host', '10.61.30.2')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('当前 SSH 经过 VPP', result.stderr)

    def test_ssh_over_old_physical_interface_is_rejected(self):
        self.assertNotEqual(self.check_ssh('eth0', '10.61.30.2').returncode, 0)

    def test_independent_management_interface_is_allowed(self):
        result = self.check_ssh('mgmt0', '10.0.0.2')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_local_tap_address_is_rejected_even_with_independent_return_route(self):
        result = self.check_ssh('mgmt0', '10.61.30.2', local_device='vpp-host')
        self.assertNotEqual(result.returncode, 0)

    def test_old_controller_restores_before_configuration_changes(self):
        result = self.run_shell(['prepare_reconfigure'], '''
mkdir -p "$CONF"
echo old-config >"$CONF/router.env"
check_management_path(){ echo guard; }
installed_ctl(){ echo old_ctl; }
old_ctl(){ test "$(cat "$CONF/router.env")" = old-config; echo "$1"; }
prepare_reconfigure
echo new-config >"$CONF/router.env"
echo rewritten
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), ['guard', 'restore', 'rewritten'])

    def test_restore_failure_prevents_reconfiguration(self):
        result = self.run_shell(['prepare_reconfigure'], '''
mkdir -p "$CONF"; touch "$CONF/router.env"
check_management_path(){ :; }; installed_ctl(){ echo old_ctl; }
old_ctl(){ return 1; }
prepare_reconfigure
echo rewritten
''')
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn('rewritten', result.stdout)

    def test_stop_failure_prevents_restore_and_reconfiguration(self):
        result = self.run_shell(['prepare_reconfigure'], '''
mkdir -p "$CONF"; touch "$CONF/router.env"
check_management_path(){ :; }; installed_ctl(){ echo old_ctl; }
systemctl(){ [ "$1" = is-active ]; }
old_ctl(){ echo restored; }
prepare_reconfigure
echo rewritten
''')
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn('restored', result.stdout)
        self.assertNotIn('rewritten', result.stdout)

    def test_dpdk_retries_missing_dependency_after_meson_failure(self):
        result = self.run_shell(['driver_path', 'configure_dpdk'], '''
mkdir -p "$SRC/dpdk/drivers/common/ionic"
touch "$SRC/dpdk/drivers/common/ionic/meson.build"
drivers=(net/ionic); opts=(--dummy); log="$T/meson.log"
meson(){
    case "$*" in
    *common/ionic*) echo configured ;;
    *) echo 'Message: Disabling ionic: missing internal dependency "common_ionic"'; return 1 ;;
    esac
}
configure_dpdk
printf '%s\\n' "${drivers[@]}"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('common/ionic', result.stdout)

    def test_dpdk_reports_unrelated_meson_failure(self):
        result = self.run_shell(['driver_path', 'configure_dpdk'], '''
drivers=(net/ionic); opts=(--dummy); log="$T/meson.log"
meson(){ echo 'compiler error'; return 1; }
configure_dpdk
''')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('compiler error', result.stdout)

    def test_old_generated_startup_is_moved_and_package_original_restored(self):
        result = self.run_shell(['migrate_startup'], '''
mkdir -p "$CONF" "$STATE"
echo '# 由 vpp-router-install.sh 生成' >"$CONF/startup.conf"
echo package >"$STATE/startup.conf.orig"
migrate_startup
cat "$CONF/startup.conf"; grep -c vpp-router-install.sh "$STATE/startup.conf.bak"
test ! -e "$STATE/startup.conf.orig"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), ['package', '1'])

    def test_package_startup_is_left_alone(self):
        result = self.run_shell(['migrate_startup'], '''
mkdir -p "$CONF" "$STATE"
echo package >"$CONF/startup.conf"
migrate_startup
cat "$CONF/startup.conf"; test ! -e "$STATE/startup.conf.bak"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, 'package\n')

    def test_write_config_never_writes_startup_conf(self):
        result = self.run_shell(['startup_nat_mode', 'nat_mode_tool', 'exec_files_have_nat',
                                 'check_nat_mode_change', 'rewrite_nat_mode_files', 'system_cpus',
                                 'write_config'], '''
mkdir -p "$CONF"; echo '# vpp-router-install.sh old' >"$CONF/startup.conf"
SYSTEMD_CPU="$T/systemd/90-vpp-router-cpu.conf"; WORKERS=0; CPUS=1
gen_startup(){ echo '# vpp-router-install.sh startup'; }
gen_router_vpp(){ :; }; gen_env(){ :; }; pinned_wan_mac(){ :; }; pinned_macs(){ :; }; pinned_loop_mac(){ :; }; save_ports(){ :; }
DNSMASQ=0; write_dnsmasq(){ :; }
write_config
cat "$CONF/startup.conf"; cat "$CONF/router.conf"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        # 旧单元仍指向 startup.conf，迁移留到 write_units 之后
        self.assertEqual(result.stdout.splitlines(), ['# vpp-router-install.sh old', '# vpp-router-install.sh startup'])

    def test_system_dnsmasq_state_is_recorded_once(self):
        result = self.run_shell(['disable_system_dnsmasq'], '''
SYSTEM_DNSMASQ="$STATE/system-dnsmasq"
systemctl(){ case $1 in is-enabled) echo "${EN:-enabled}" ;; is-active) echo active ;; *) echo "$*" >>"$T/calls" ;; esac; }
disable_system_dnsmasq
EN=masked disable_system_dnsmasq
cat "$SYSTEM_DNSMASQ" "$T/calls"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), ['enabled active'] + ['disable dnsmasq.service', 'mask dnsmasq.service'] * 2)

    def test_startup_migrates_only_after_units_point_to_router_conf(self):
        main = function('main')
        self.assertLess(main.index('\twrite_units\n'), main.index('\tmigrate_startup\n'))
        self.assertNotIn('migrate_startup', function('write_config'))

    def distro(self, state, active, answer, body='ask_distro_vpp; echo "mask=$MASK_DISTRO"'):
        return self.run_shell(['ask_distro_vpp'], f'''
systemctl(){{
    case $1 in
    is-enabled) echo {state} ;;
    is-active) return {0 if active else 1} ;;
    esac
}}
ask_yn(){{ return {0 if answer else 1}; }}
{body}
''')

    def test_distro_vpp_declined_while_enabled_stops_install(self):
        result = self.distro('enabled', False, False)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn('mask=', result.stdout)

    def test_distro_vpp_declined_while_disabled_continues(self):
        result = self.distro('disabled', False, False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, 'mask=0\n')

    def test_distro_vpp_absent_or_masked_is_not_asked(self):
        for state in ('', 'masked'):
            result = self.distro(state, False, False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, 'mask=0\n')

    def test_mask_records_first_state_and_uninstall_restores_it(self):
        result = self.run_shell(['mask_distro_vpp', 'unmask_distro_vpp'], '''
STATEFILE="$T/unit"; echo enabled >"$STATEFILE"
systemctl(){
    echo "$*" >>"$T/calls"
    case $1 in
    is-enabled) cat "$STATEFILE" ;;
    mask) echo masked >"$STATEFILE" ;;
    esac
}
MASK_DISTRO=1
mask_distro_vpp; mask_distro_vpp
cat "$DISTRO_MASKED"
unmask_distro_vpp
test ! -e "$DISTRO_MASKED"
grep -c '^mask' "$T/calls"; grep -x 'enable vpp.service' "$T/calls"; grep -c -- '--now vpp' "$T/calls"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), ['enabled', '2', 'enable vpp.service', '2'])

if __name__ == '__main__':
    unittest.main()
