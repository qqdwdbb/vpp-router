#!/usr/bin/env python3
"""Build fault-injection tap_plugin variants from the installer build tree.

Variants: cand (tree source + hook); nosig (cand without the 0 -> 1 signal,
a control that must stall: run the test with --expect-stall); skipdown (cand
that stops polling for admin-down queues, a control that must fail the
admin-down check). Output: <out>/<variant>/tap_plugin.so. Run as root on the
router that has the installer build tree, with the tree carrying 0005 and
0059; it only reads the build tree. Then, keeping off the live VPP cores:
  integration_tap_refill_retry.py --plugins <out>/cand --workers 0|2 --cpus 5,6-7 --report r.json
"""
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

BUILD = Path('/usr/local/src/vpp-router/build-vpp')
ORIGINAL = Path('/usr/local/src/vpp-router/vpp/src')
TARGET = 'lib/vpp-router/vpp_plugins/tap_plugin.so'
SIGNAL = '''          if (__atomic_exchange_n (&rxq->refill_pending, 1,
                                   __ATOMIC_ACQ_REL) == 0)
            vlib_process_signal_event_mt (vm, tap_refill_retry_node.index,
                                          0, 0);
'''
HOOK_CLI = '''
/* Test build only: never part of a production build. */
static clib_error_t *
tap_refill_fault_cli (vlib_main_t *vm, unformat_input_t *input,
                      vlib_cli_command_t *cmd)
{
  u32 value;
  if (!unformat (input, "%u", &value) || value > 1)
    return clib_error_return (0, "expected 0 or 1");
  vlib_worker_thread_barrier_sync (vm);
  tap_test_fail_refill = value;
  vlib_worker_thread_barrier_release (vm);
  return 0;
}
VLIB_CLI_COMMAND (tap_refill_fault_command, static) = {
  .path = "test tap-refill-fail",
  .short_help = "test tap-refill-fail <0|1> (isolated tests only)",
  .function = tap_refill_fault_cli,
};
'''


def build(out, variant):
    output = (out/variant).resolve()
    if output.exists():
        shutil.rmtree(output)
    source = output/'src'
    shutil.copytree(ORIGINAL/'plugins/tap', source/'plugins/tap')
    node = source/'plugins/tap/rx_node.c'
    text = node.read_text()
    anchor = '  n_slots = vlib_buffer_alloc_to_ring_from_pool ('
    assert text.count(anchor) == 1
    text = text.replace(anchor, '  n_slots = tap_test_fail_refill ? 0 : vlib_buffer_alloc_to_ring_from_pool (')
    marker = 'static_always_inline void\ntap_refill_vring'
    assert text.count(marker) == 1
    text = text.replace(marker, 'static u32 tap_test_fail_refill;\n\n' + marker)
    assert text.count(SIGNAL) == 1, 'tree rx_node.c does not carry 0059'
    if variant == 'nosig':
        text = text.replace(SIGNAL, '          __atomic_store_n (&rxq->refill_pending, 1, __ATOMIC_RELEASE);\n')
    if variant == 'skipdown':
        keep = '''                pending = 1;
                if (tif->admin_up)
'''
        assert text.count(keep) == 1
        text = text.replace(keep, '''                if (tif->admin_up && (pending = 1))
''')
    node.write_text(text + HOOK_CLI)
    line = subprocess.check_output(['ninja', '-t', 'commands', TARGET], cwd=BUILD, text=True).splitlines()[-1]
    link = shlex.split(line.removeprefix(': && ').removesuffix(' && :'))
    assert not any(t in ('&&', ';', '|') for t in link)
    replacements = {}
    for obj in [t for t in link if t.endswith('.o')]:
        line = subprocess.check_output(['ninja', '-t', 'commands', obj], cwd=BUILD, text=True).splitlines()[-1]
        command = shlex.split(line)
        relative = Path(command[command.index('-c') + 1]).relative_to(ORIGINAL)
        destination = output/obj
        destination.parent.mkdir(parents=True, exist_ok=True)
        command.insert(1, '-I' + str(source/'plugins'))
        for flag in ('-o', '-MF', '-MT', '-MQ'):
            if flag in command:
                command[command.index(flag) + 1] = str(destination) + ('.d' if flag == '-MF' else '')
        command[command.index('-c') + 1] = str(source/relative)
        subprocess.run(command, cwd=BUILD, check=True)
        replacements[obj] = str(destination)
    link = [replacements.get(t, t) for t in link]
    link[link.index('-o') + 1] = str(output/'tap_plugin.so')
    subprocess.run(link, cwd=BUILD, check=True)
    print(output/'tap_plugin.so')


if __name__ == '__main__':
    out = Path(sys.argv[1])
    for variant in sys.argv[2:] or ['cand', 'nosig']:
        build(out, variant)
