# 0049：分段统计、降频竞争与长尾定位

2026-11-27，RK3588 开发板，内核 6.1.57，主线程 cpu1、A55 worker cpu2，policy0 使用 schedutil。

本轮已确认两类等待：**sysfs 写入阶段的读写锁等待，以及 policy 更新执行阶段的 regulator 锁、PMIC SPI
通信和电压稳定等待**。关键样本的 QoS 入队等待只有 21–54 μs，不能把长尾简单归因于工作队列排队。
此前 13.239 ms 样本仅记录了频率事件，没有同次 work/sched/stack 数据；本轮未复现同样长的样本，
不能倒推旧样本的唯一根因。

后续固定合法 OPP 电压的 A/B 测试，以及整机功耗测量的硬件限制，见
[固定电压切频实验](rk3588-fixed-opp-voltage.md)。

## 降频竞争修正

0049 保持 RX 线程原来的轻量发布机制，不增加 RX 锁或 sysfs 操作。控制线程在两个位置复核请求：

1. 准备写 idle 前，重新读取各 worker 的已发布请求；保持期被续订则取消降频。
2. idle 写入返回后再次检查；若写入期间出现新请求，立即补写 boost，维持 active，不发布周期结束状态，
   不先进入 eventfd 等待。

`show dpdk dvfs` 增加 `release_cancelled` 和 `release_reboosts` 计数。ASan/UBSan 测试确定性注入
“外层扫描后、idle 写入前续订”和“idle 写入期间续订”，验证取消、补偿和后续正常释放。
这修正了按旧快照降频以及等待下一轮才补升频的问题；已经提交到内核的降频动作无法由用户态原子撤销，
不承诺物理频率绝无瞬时下降。真实测试的突发间隔为 600 ms，没有专门制造 100 ms 到期边界。

## 分段统计与关联边界

[分析工具](../../benchmarks/analysis/vrouter_dvfs_latency.py)保留原字段，并增加：

| 字段 | 定义 |
|---|---|
| trigger_to_wake_us | RX 发布到控制线程开始处理 |
| wake_to_write_us | 控制线程开始处理到写入开始 |
| write_duration_us | pwrite 调用耗时 |
| write_end_to_frequency_us | pwrite 返回到首次目标频率事件，可为负 |
| trigger_to_frequency_us | RX 发布到首次目标频率事件 |

新增 `during_write`，保留负间隔；写入失败记 `request_error`。匹配不能跨越下一个请求周期，避免把后续请求
的频率事件借给前一个周期。已在高频、写入前自然升频、未知基线和未观测到的情况仍单独标记。

定向 tracing 进一步关联 syscall 窗口内、由控制线程 TID 提交的 `handle_update`，按 work 指针及 queue/start/end
配对，而非只找后续同名函数。`qos_contains_frequency` 只表示时间重叠，`qos_emitted_frequency` 还要求频率事件
由该 work 的执行线程发出；二者不能混用。并行的 `sugov_work` 仅作上下文，不自动认定由这次写入触发。

ftrace 的命令名缓存可能把行首显示为 `<...>`。工具使用采集元数据和 sched 事件正文中的 TID/任务名关联，
不因行首缺少名字而把数据误判为没有提交 work。不存在唯一匹配时保持未观测/合并或歧义状态。

work 的执行耗时进一步拆成不可运行等待、可运行但未获得 CPU 的时间，以及 on-CPU-or-IRQ 时间；最后一项
包括中断时间，不等同于纯 CPU 执行时间。条件内核栈标记 regulator ww_mutex、普通 mutex、PMIC SPI 完成、
regulator 稳定延时等等待；栈次数不是等待时长。

## 采集方法

[采集工具](../../benchmarks/diagnostics/vrouter_dvfs_trace.py)仅操作自己创建的 trace instance，不改变全局 tracer。
使用 mono 时钟，动态解析本机 handle_update / sugov_work 的唯一符号地址，按 function 过滤：

- workqueue 的 queue_work / execute_start / execute_end；
- sched_kthread_work 的 queue_work / execute_start / execute_end，覆盖 schedutil 慢速路径；
- power:cpu_frequency，只保留代表 CPU0；
- sched_wakeup / sched_wakeup_new / sched_switch，只保留 kworker、sugov:0、dpdk-dvfs 相关记录。

可选 `--stacks` 仅在控制器、sugov:0 和控制器所绑定 CPU 的 kworker 以不可运行状态切出时记录栈。
不打开全函数跟踪、不改变 schedstats 开关、不修改 governor 优先级。采集本身仍有开销，不能把带 tracing 的
吞吐结果当成无观测开销的性能认证。

```sh
# root；enable 后再开始带栈采集，以便取得控制线程 TID 和 affinity。
vppctl set dpdk dvfs policy policy0 idle 408000 boost 1800000
python3 benchmarks/diagnostics/vrouter_dvfs_trace.py start \
  --name vpp-dvfs-detail --cpu 0 --buffer-kb 32768 --stacks >metadata.json
# 执行受控突发；最后等待 100 ms 保持期释放。
vppctl show dpdk dvfs >requests.txt
vppctl set dpdk dvfs disable
/usr/local/bin/vpp-system frequency-guard --config /etc/vpp/system.json
python3 benchmarks/diagnostics/vrouter_dvfs_trace.py stop \
  --name vpp-dvfs-detail --output detail-trace.txt
python3 benchmarks/analysis/vrouter_dvfs_latency.py \
  --requests requests.txt --trace detail-trace.txt --metadata metadata.json \
  --work-output work.csv >latency.csv
```

stop 保存各 CPU 的丢失计数并移除 instance 和 stack trigger；有丢失则报错。本轮三次记录的 overrun、commit
overrun、dropped events 全为 0。实验另有独立 systemd 超时恢复，避免 SSH 中断后遗留低频配置和持续 tracing。

## 三轮结果

4 个已预热 UDP 流、64B 帧、NAT44-ED，每次 20 ms 突发、间隔 600 ms，目标 300 kpps。
家庭网络背景流量未隔离。接收端 TPACKET_V3 按唯一序号对账；以下各轮均无重复，发送 tx_dropped 和接收
capture_dropped / capture_freezes 均无增量。

| 轮次 | 观测 | 突发次数 | 发送 | 唯一接收 | 缺包 |
|---|---|---:|---:|---:|---:|
| 1 | work/sched，不带阻塞栈 | 100 | 600000 | 596341 | 3659 |
| 2 | work/sched + 条件阻塞栈 | 100 | 600000 | 600000 | 0 |
| 3 | work/sched + 条件阻塞栈 | 200 | 1200000 | 1200000 | 0 |

差异说明短测或单次长测零丢包不能证明 408 MHz 安全，也不能据此认定降频竞争修正解决了所有丢包。
最终仍恢复保存的 **1.2–1.8 GHz、schedutil**，实验控制器关闭。

### 例一：写入后的长尾落在 regulator 路径

第三轮 id=83，触发前为 1.2 GHz，达到 1.8 GHz：

| 阶段 | 耗时 |
|---|---:|
| trigger → wake | 78.461 μs |
| wake → write | 0 μs（输出分辨率内） |
| write duration | 67.377 μs |
| write end → frequency | **6121.803 μs** |
| trigger → frequency | **6267.641 μs** |

同一控制线程在 syscall 内提交的 QoS work，仅排队 **21 μs**，执行 **6156 μs**。其中不可运行等待
**5899 μs**、可运行等待 79 μs、on-CPU-or-IRQ 178 μs。频率事件由该 work 的执行线程发出。
阻塞栈分别进入：

```text
handle_update → refresh_frequency_limits → cpufreq_set_policy → sugov_limits
→ __cpufreq_driver_target → rockchip_cpufreq_opp_set_rate → dev_pm_opp_set_rate
→ regulator_set_voltage
    → regulator_lock_dependent → regulator_lock_recursive → ww_mutex_lock
    → RK806 regmap / SPI → rockchip_spi_transfer_one → wait_for_completion_timeout
    → _regulator_delay_helper → usleep_range_state
```

因此该样本的主要耗时在 QoS 开始执行之后的 regulator 锁和电压调整等待，不在入队排队，也不在用户态通知。
本次记录不能再把这些等待细分归因给某个电源轨或锁持有者；没有据此宣称已定位所有 PMIC/硬件长尾。

### 例二：sysfs 写入本身也会等锁

第三轮 id=144，pwrite 耗时 **4678.886 μs**，其中不可运行等待 **4602 μs**。
阻塞栈明确为：

```text
pwrite64 → kernfs_fop_write_iter → sysfs_kf_write → store
→ down_write → rwsem_down_write_slowpath → schedule
```

目标频率事件在写入返回前 66.097 μs 已出现，由另一个 kworker 发出；本次写入提交的新 work 随后只执行 4 μs。
因此它是 `during_write`，不能把该频率事件严格当作本次写入的结果。第一轮还观测到 6.524 ms 的总延迟，
其中 pwrite 占 4.858 ms；另一个样本的控制线程响应达到 2.879 ms，说明线程调度也不是始终可忽略。

## 证据与验证

- [逐请求五段统计及关联结果](measurements/dvfs-detail-20261127/requests.csv)，共 413 个已结束周期，包含背景流量触发。
- [关联 work 及关键窗口上下文](measurements/dvfs-detail-20261127/work.csv)，仅为完整 work 流的相关子集。
- [三轮汇总](measurements/dvfs-detail-20261127/results.json)。
- [关键样本内核栈](measurements/dvfs-detail-20261127/longtail-stacks.txt)。

ARM64 插件构建通过；控制器在 Linux ARM64、AMD64 各通过 3 项 ASan/UBSan 测试，包含两处续订竞争。
分析工具 7 项单元测试通过，覆盖五段时间、负间隔、周期边界、同一 work 再次入队、阻塞/可运行分解、命令名
缓存缺失、同线程发出频率事件及栈关联；相关源文件按完整补丁顺序应用检查通过。

部署备份和最新原始 trace 位于 RK3588 开发板：`/var/lib/vpp-router/backups/pre-dvfs-tracing-20261127/`。
本轮未添加 direct backend，未修改持久频率配置、CPU 布局、RT 优先级或 NAT 模式，也未重启整机。
结束后六项相关服务均 active，外网 ping 3 次零丢包；已安装插件与构建产物 SHA256 一致，测试 namespace、
trace instance、stack trigger 和超时救援 timer 均已清理。
