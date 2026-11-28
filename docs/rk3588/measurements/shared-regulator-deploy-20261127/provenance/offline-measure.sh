#!/bin/bash
set -Eeuo pipefail
W=/var/lib/vpp-router/backups/shared-regulator-kernel-20261127
p=/sys/devices/system/cpu/cpufreq/policy0
r=/sys/kernel/debug/regulator/vdd_cpu_lit_s0
marker=$(sed -n 's/.*vpp_kernel_probe=\([^ ]*\).*/\1/p' /proc/cmdline)
case "$marker" in baseline|patched) ;; *) exit 0;; esac
D="$W/results-$marker"
mkdir "$D"
exec >"$D/job.log" 2>&1
finish() {
 status=$?
 trap - EXIT
 echo 1800000 >"$p/scaling_setspeed" 2>/dev/null || true
 rmmod vrouter_opp_voltage_hold 2>/dev/null || true
 echo "exit_status=$status"
 for policy in /sys/devices/system/cpu/cpufreq/policy*; do
  max=$(cat "$policy/cpuinfo_max_freq")
  echo "$max" >"$policy/scaling_max_freq" || true
  echo "$max" >"$policy/scaling_min_freq" || true
  echo performance >"$policy/scaling_governor" || true
 done
 dmesg >"$D/dmesg.txt" || true
 sync
 systemctl --no-block reboot || /sbin/reboot -f
}
trap finish EXIT
uname -a >"$D/uname.txt"
cat /proc/cmdline >"$D/cmdline.txt"
cat /proc/sys/kernel/random/boot_id >"$D/boot-id.txt"
test "$(uname -r)" = '6.1.57-rt16-dvfs-test'
if test "$marker" = patched; then
 grep -q '^regulator_set_voltage_pair$' /sys/kernel/tracing/available_filter_functions
else
 ! grep -q '^regulator_set_voltage_pair$' /sys/kernel/tracing/available_filter_functions
fi
mountpoint -q /sys/kernel/debug || mount -t debugfs debugfs /sys/kernel/debug
mountpoint -q /sys/kernel/tracing || mount -t tracefs tracefs /sys/kernel/tracing
# All external frequency agents are masked for this one-shot boot.
echo 1800000 >"$p/scaling_max_freq"
echo 408000 >"$p/scaling_min_freq"
echo userspace >"$p/scaling_governor"
latency() {
 name=$1
 out="$D/$name"
 instance=/sys/kernel/tracing/instances/vpp-direct-transition
 mkdir "$out" "$instance"
 echo 0 >"$instance/tracing_on"
 echo mono >"$instance/trace_clock"
 echo 4096 >"$instance/buffer_size_kb"
 echo 'cpu_id == 0' >"$instance/events/power/cpu_frequency/filter"
 echo 1 >"$instance/events/power/cpu_frequency/enable"
 echo 1 >"$instance/tracing_on"
 taskset -c 6 "$W/transition" "$p" "$r" 100 >"$out/samples.csv"
 echo 0 >"$instance/tracing_on"
 cat "$instance/trace" >"$out/trace.txt"
 for stats in "$instance"/per_cpu/cpu*/stats; do echo "$stats"; cat "$stats"; done >"$out/stats.txt"
 echo 0 >"$instance/events/enable"
 rmdir "$instance"
}
python3 "$W/vrouter_regulator_calls.py" --output "$D/calls-normal" -- "$W/transition" "$p" "$r" 10
latency latency-normal
echo 1800000 >"$p/scaling_setspeed"
insmod "$W/artifacts/vrouter_opp_voltage_hold.ko"
python3 "$W/vrouter_regulator_calls.py" --output "$D/calls-held" -- "$W/transition" "$p" "$r" 10
latency latency-held
echo 1800000 >"$p/scaling_setspeed"
rmmod vrouter_opp_voltage_hold
python3 "$W/vrouter_regulator_calls.py" --output "$D/calls-same-opp" -- "$W/transition" "$p" "$r" 10 600000
touch "$D/pass"
echo 'AUTONOMOUS_MEASUREMENT_PASS'
