"""Check monotonic trace correlation without counting an earlier boost as ours."""
import importlib.util
from pathlib import Path
import unittest

p = Path(__file__).resolve().parents[2] / 'benchmarks/analysis/vrouter_dvfs_latency.py'
spec = importlib.util.spec_from_file_location('dvfs_latency', p)
latency = importlib.util.module_from_spec(spec)
spec.loader.exec_module(latency)


class LatencyAnalysisTests(unittest.TestCase):
    def test_trace_precision_cpu_filter_and_request_parse(self):
        events = latency.frequency_events('''
 worker [001] 1.123456789: cpu_frequency: state=408000 cpu_id=0
 worker [001] 1.123456790: cpu_frequency: state=2256000 cpu_id=4
 worker [001] 1.125000000: cpu_frequency: state=1800000 cpu_id=0
''', 0)
        self.assertEqual(events, [(1123456789, 408000), (1125000000, 1800000)])
        rows = latency.requests('header\n0 1124000000 20 30 50 100100 0\n')
        result = latency.correlate(rows, events, 1800000)[0]
        self.assertEqual(result['status'], 'after_write')
        self.assertEqual(result['frequency_us'], 1000)
        self.assertEqual(result['trigger_to_wake_us'], '20')
        self.assertEqual(result['wake_to_write_us'], 10)
        self.assertEqual(result['write_duration_us'], 20)
        self.assertEqual(result['write_end_to_frequency_us'], 950)

    def test_already_high_natural_boost_unknown_and_timeout(self):
        def request(ns, write=100):
            return dict(id='0', trigger_ns=str(ns), wake_us='20',
                        write_begin_us=str(write), write_end_us='200',
                        hold_us='100100', error='0')
        events = [(1000000000, 408000), (1001000000, 1800000)]
        cases = [(request(1002000000), 'already_high'),
                 (request(1000850000), 'during_write'),
                 (request(1000900000, 200), 'before_write'),
                 (request(999900000), 'unknown_baseline'),
                 (request(800000000), 'not_observed')]
        for row, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(latency.correlate([row], events, 1800000)[0]['status'], expected)

    def test_during_write_keeps_negative_gap_and_does_not_borrow_next_request(self):
        rows = latency.requests('0 1000000000 20 50 200 100100 0\n'
                                '1 1000500000 20 50 200 100100 0\n')
        events = [(999000000, 408000), (1000100000, 1800000)]
        first = latency.correlate(rows, events, 1800000)[0]
        self.assertEqual(first['status'], 'during_write')
        self.assertEqual(first['write_end_to_frequency_us'], -100)
        later = [(999000000, 408000), (1000600000, 1800000)]
        result = latency.correlate(rows, later, 1800000)
        self.assertEqual(result[0]['status'], 'not_observed')
        self.assertEqual(result[1]['status'], 'during_write')
        rows[0]['error'] = '5'
        self.assertEqual(latency.correlate(rows, events, 1800000)[0]['status'], 'request_error')

    def test_work_matching_and_blocked_vs_runnable_time(self):
        text = """
 idle-0 [001] d.... 0.999500: sched_kthread_work_queue_work: work struct=bbb function=sugov_work worker=ccc
 sugov:0-30 [001] ..... 0.999800: sched_kthread_work_execute_start: work struct bbb: function sugov_work
 dpdk-dvfs-10 [001] d.... 1.000010: workqueue_queue_work: work struct=aaa function=handle_update workqueue=events req_cpu=8 cpu=1
 kworker/1:2-20 [001] ..... 1.000100: workqueue_execute_start: work struct aaa: function handle_update
 kworker/1:2-20 [001] d.... 1.000200: sched_switch: prev_comm=kworker/1:2 prev_pid=20 prev_prio=120 prev_state=D ==> next_comm=vpp_main next_pid=40 next_prio=120
 sugov:0-30 [002] d.... 1.000300: sched_switch: prev_comm=sugov:0 prev_pid=30 prev_prio=-1 prev_state=R+ ==> next_comm=other next_pid=50 next_prio=-1
 other-50 [002] d.... 1.000600: sched_wakeup: comm=kworker/1:2 pid=20 prio=120 target_cpu=001
 vpp_main-40 [001] d.... 1.000900: sched_switch: prev_comm=vpp_main prev_pid=40 prev_prio=120 prev_state=S ==> next_comm=kworker/1:2 next_pid=20 next_prio=120
 other-50 [002] d.... 1.001000: sched_switch: prev_comm=other prev_pid=50 prev_prio=-1 prev_state=S ==> next_comm=sugov:0 next_pid=30 next_prio=-1
 kworker/1:2-20 [001] ..... 1.001500: cpu_frequency: state=1800000 cpu_id=0
 sugov:0-30 [002] ..... 1.001700: sched_kthread_work_execute_end: work struct bbb: function sugov_work
 kworker/1:2-20 [001] ..... 1.002000: workqueue_execute_end: work struct aaa: function handle_update
"""
        events = sorted(latency.trace_events(text), key=lambda e: e['ns'])
        items = latency.work_items(events)
        qos = next(w for w in items if w['function'] == 'handle_update')
        self.assertEqual(qos['queue_to_start_us'], 90)
        self.assertEqual(qos['execution_us'], 1900)
        self.assertEqual(qos['blocked_us'], 400)
        self.assertEqual(qos['runnable_us'], 300)
        self.assertEqual(qos['on_cpu_or_irq_us'], 1200)
        governor = next(w for w in items if w['function'] == 'sugov_work')
        self.assertEqual(governor['runnable_us'], 700)
        rows = latency.correlate(latency.requests('0 1000000000 2 5 50 100100 0'),
                                 [(999000000, 408000), (1001500000, 1800000)], 1800000)
        latency.attach_work(rows, items, events=events)
        self.assertEqual(rows[0]['qos_match'], 'unique')
        self.assertTrue(rows[0]['qos_contains_frequency'])
        self.assertTrue(rows[0]['qos_emitted_frequency'])
        self.assertEqual(rows[0]['sugov_work_ids'], str(governor['id']))
        concurrent = [dict(e, pid=30) if e['event'] == 'cpu_frequency' else e for e in events]
        latency.attach_work(rows, items, events=concurrent)
        self.assertTrue(rows[0]['qos_contains_frequency'])
        self.assertFalse(rows[0]['qos_emitted_frequency'])
        duplicate = dict(qos, id=10)
        latency.attach_work(rows, items + [duplicate])
        self.assertEqual(rows[0]['qos_match'], 'ambiguous')
        self.assertIsNone(rows[0]['qos_id'])

    def test_requeued_work_is_paired_by_instance_not_next_function_name(self):
        text = """
 dpdk-dvfs-10 [001] d.... 1.000000: workqueue_queue_work: work struct=aaa function=handle_update workqueue=events req_cpu=8 cpu=1
 kworker/1:2-20 [001] ..... 1.001000: workqueue_execute_start: work struct aaa: function handle_update
 dpdk-dvfs-10 [001] d.... 1.002000: workqueue_queue_work: work struct=aaa function=handle_update workqueue=events req_cpu=8 cpu=1
 kworker/1:2-20 [001] ..... 1.003000: workqueue_execute_end: work struct aaa: function handle_update
 kworker/1:2-20 [001] ..... 1.004000: workqueue_execute_start: work struct aaa: function handle_update
 kworker/1:2-20 [001] ..... 1.005000: workqueue_execute_end: work struct aaa: function handle_update
"""
        items = latency.work_items(latency.trace_events(text))
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0]['execution_us'], 2000)
        self.assertEqual(items[1]['queue_to_start_us'], 2000)
        self.assertEqual(items[1]['execution_us'], 1000)

    def test_saved_comm_cache_miss_uses_recorded_controller_tid(self):
        rows = latency.correlate(latency.requests('0 1000000000 2 5 50 100100 0'),
                                 [(999000000, 408000), (1001500000, 1800000)], 1800000)
        item = dict(id=1, function='handle_update', queue_comm='<...>', queue_pid=10,
                    queue_ns=1000010000, start_ns=1000100000, end_ns=1002000000,
                    executor_pid=20, executor_comm='kworker/1:2')
        latency.attach_work(rows, [item], controller_tids=[10])
        self.assertEqual(rows[0]['qos_match'], 'unique')
        latency.attach_work(rows, [item], controller_tids=[11])
        self.assertEqual(rows[0]['qos_match'], 'not_observed_or_coalesced')
        events = latency.trace_events('<...>-0 [001] d.... 0.999999: sched_wakeup: comm=dpdk-dvfs pid=10 prio=120 target_cpu=001')
        latency.attach_work(rows, [item], events=events)
        self.assertEqual(rows[0]['qos_match'], 'unique')

    def test_blocked_stack_is_associated_with_pid_and_execution_window(self):
        text = """
 <...>-20 [001] d.... 1.000200: <stack trace>
 => __schedule
 => wait_for_completion_timeout
 => rockchip_spi_transfer_one
 => rk806_spi_bus_read
 => regulator_set_voltage
 => handle_update
 <...>-20 [001] d.... 1.002000: <stack trace>
 => __schedule
 => rwsem_down_write_slowpath
 => store
 <...>-20 [001] d.... 1.003000: <stack trace>
 => __ww_mutex_lock_slowpath
 => regulator_lock_recursive
 <...>-20 [001] d.... 1.004000: <stack trace>
 => usleep_range_state
 => _regulator_delay_helper
"""
        stacks = latency.blocked_stacks(text)
        self.assertEqual(latency.stack_summary(stacks, 20, 1000000000, 1001000000),
                         'pmic_spi_completion:1')
        self.assertEqual(latency.stack_summary(stacks, 20, 1001500000, 1002500000),
                         'rwsem:1')
        self.assertEqual(latency.stack_summary(stacks, 21, 1000000000, 1003000000), '')
        self.assertEqual(latency.stack_summary(stacks, 20, 1002500000, 1004500000),
                         'regulator_delay:1,regulator_ww_mutex:1')


if __name__ == '__main__':
    unittest.main()
