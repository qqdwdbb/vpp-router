# 固定 1.8 GHz 的空闲工况与固定电压切频实验

2026-11-27，RK3588 / A55，内核 6.1.57。设备树型号为 FriendlyElec NanoPi R6S。

## 整机空闲功耗：本次无法取得实际瓦数

板上 hwmon0–6 只有温度，hwmon7 / simple-vin 只有输入电压；power_supply 也没有电流或功率读数。
用户确认没有外接功耗计、智能插座等设备，且只能远程操作。因此本次**没有整机实际空闲功耗数据**，
数据文件中的 `whole_system_power_w` 为 null，不以温度、CPU 利用率或输入电压代替瓦数。

工况已验证：policy0（CPU0–3）上下限均为 1.8 GHz，原 governor 为 schedutil；wan0、lan0 的 DPDK RX 队列
保持 adaptive，TAP 队列为 interrupt。连续 10 个一秒采样均读回 1.8 GHz、925 mV，worker cpu2 的 CPU 使用率
约 2.10%，温度约 38.85–40.69°C。家庭网络背景流量未隔离，这只能验证低负载工况，不能证明严格无流量空闲。
[工况数据](measurements/opp-voltage-20261127/fixed-1800-adaptive-idle.json)。

## 固定电压的选择与实现

本机生效 OPP 表（CPU 和 memory 两个 consumer 共用同一 vdd_cpu_lit_s0 电源轨）：

| A55 频率 | 两路 OPP 的目标/最低电压 | 两路允许最高电压 |
|---|---:|---:|
| 408 / 600 / 816 / 1008 MHz | 675 mV | 950 mV |
| 1200 MHz | 700 mV | 950 mV |
| 1416 MHz | 737.5 mV | 950 mV |
| 1608 MHz | 825 mV | 950 mV |
| 1800 MHz | **925 mV** | 950 mV |

所以选用本机 1.8 GHz OPP 的 **925 mV**，在所有被测频点的允许范围内；没有降压，也没有超出 OPP 上限。
[生效 OPP 表](measurements/opp-voltage-20261127/a55-opp-table.txt)。

没有直接写 regulator debugfs 的 voltage 文件。[厂商内核实现](https://github.com/friendlyarm/kernel-rockchip/blob/nanopi6-v6.1.y/drivers/regulator/core.c)
在该写入函数中会同时改写其他 consumer 的电压请求，不适合本次要求的约束恢复。
改用临时 [regulator 投票模块](../../benchmarks/diagnostics/vrouter_opp_voltage_hold.c)：

- 从 CPU0 的 live 1.8 GHz OPP 读取电压；不是 925000 μV 则拒绝加载。
- 用独立 regulator handle 提交 min=max=925000 μV 的投票；不改 OPP 表、PMIC 寄存器或 CPU/memory 自身的请求。
- 卸载时只放宽并删除该投票，由 regulator 框架按仍有效的 CPU/memory 请求重新聚合。

这是针对本机电压 bin 的诊断模块，不自动编译或安装到启动流程。使用前需核对每个目标 OPP、两路 supply
的电压范围。实际加载用本机匹配的 6.1.57 headers 构建，vermagic 为 aarch64 / modversions。

[加载时的 consumer](measurements/opp-voltage-20261127/held-consumers.txt)多出一条 925000–925000 μV 投票；
[卸载后](measurements/opp-voltage-20261127/after-unload-consumers.txt)该项消失，原 debug consumer 仍为 0–0。
所有 100 次固定电压尝试的低频、高频端点都读回 925000 μV。这里确认的是 regulator 的名义电压读回，
固定物理供电目标并不等同于跳过 regulator 锁、查询或整个 PMIC 调用路径。

## 测量口径

为单独比较频率请求，临时使用 **userspace governor + scaling_setspeed**，上下限为 408 MHz–1.8 GHz。
[测量程序](../../benchmarks/diagnostics/vrouter_cpufreq_transition.c)绑定到 CPU6，避免把采样进程运行在被测 A55 上：

1. 写入 408 MHz，等待 100 ms。
2. 读取当前频率及电压，然后等待 20 ms，让诊断读取离开计时区间。
3. CLOCK_MONOTONIC 记录高频 pwrite 的开始、结束；计时区间内只执行写入。
4. 等待 20 ms，读回高频频率、电压。

独立 trace instance 使用 mono 时钟，仅记录 CPU0 的 power:cpu_frequency；切换完成时间取驱动完成通知。
统计的是 **开始直接写入频率请求 → 内核报告达到 1.8 GHz**，不包含 RX 检测、eventfd 唤醒或模式切换。
不是外部仪器对 PLL/供电瞬态的测量，也没有在本次实验中验证 NAT 丢包。

[分析工具](../../benchmarks/analysis/vrouter_cpufreq_transition.py)同时要求预检读数和**请求开始时最近的内核频率事件**
均为 408 MHz，避免把 20 ms 预检间隔内已经升频的情况误当作 408→1800 MHz。另要求写入成功、结束端点
读回 1.8 GHz，且同步写入区间内存在目标频率事件（允许 ftrace 文本的 1 μs 时间精度）。
固定电压模式若任何端点电压不符会报错，不静默筛掉电压不符的样本。

## A/B 结果

每组 100 次尝试；严格筛选后**两组各 89 个有效样本**。正常调压组排除 3 个预检不在低频、8 个请求时
不在低频的样本；固定电压组分别排除 5 个和 6 个。两组 trace 的 overrun、commit overrun、dropped events
全为 0。P95 使用 nearest-rank；这不是最坏延迟上界。

| 供电方式 | 有效样本 | 请求→频率完成中位数 | P95 | 本次最大值 |
|---|---:|---:|---:|---:|
| 正常 OPP 调压，675→925 mV | 89 | **1.727 ms** | 1.795 ms | **7.672 ms** |
| 独立投票固定 925 mV | 89 | **1.287 ms** | 1.330 ms | **1.355 ms** |

固定电压组的中位数约降低 25.5%。同组 pwrite 完成的中位数为 1.300 ms，略晚于频率完成事件，符合该同步
调频路径的测量口径。本次固定电压组没有观察到前一组的约 7.7 ms 长尾，但 89 个样本不能证明长尾完全消失。
仍有约 1.3 ms 的切换开销，不能把“电压不变”理解为整个 regulator/PMIC 路径已被绕过。

## 数据与复现

- [汇总](measurements/opp-voltage-20261127/results.json)。
- 原始请求：[正常调压](measurements/opp-voltage-20261127/baseline.csv)、[固定电压](measurements/opp-voltage-20261127/held.csv)。
- 逐样本筛选及延迟：[正常调压](measurements/opp-voltage-20261127/baseline-analysis.csv)、[固定电压](measurements/opp-voltage-20261127/held-analysis.csv)。
- 原始频率事件：[正常调压](measurements/opp-voltage-20261127/baseline-trace.txt)、[固定电压](measurements/opp-voltage-20261127/held-trace.txt)。

仅复算数据，不需要 root 或硬件：

```sh
D=docs/rk3588/measurements/opp-voltage-20261127
python3 benchmarks/analysis/vrouter_cpufreq_transition.py \
  --samples "$D/baseline.csv" --trace "$D/baseline-trace.txt" --output /tmp/baseline-analysis.csv
python3 benchmarks/analysis/vrouter_cpufreq_transition.py \
  --samples "$D/held.csv" --trace "$D/held-trace.txt" --held-uv 925000 --output /tmp/held-analysis.csv
```

模块构建时在临时目录放源文件及 `obj-m += vrouter_opp_voltage_hold.o` 的 Makefile，执行
`make -C /lib/modules/$(uname -r)/build M=<临时目录> modules`。C 测量程序使用
`cc -O2 -Wall -Wextra -Werror` 编译。本轮实际构建、加载、卸载和 200 次尝试均完成；分析工具的两项测试验证了
预检时刻与请求时刻不一致的筛选，以及固定电压不符时拒绝输出统计。

## 恢复状态

本轮开始的运行快照是 schedutil、min=max=1.8 GHz；实验结束按该快照恢复，RX 仍为 adaptive。
临时模块已卸载，独立 trace instance 和超时恢复 timer 已清理，保存的管理配置、OPP 表与 CPU 布局未改。
六项相关服务均 active，外网 ping 3 次零丢包。本轮没有重启整机或重启 VPP。

原始记录、恢复脚本及临时模块构建产物保留在：
`/var/lib/vpp-router/backups/pre-opp-voltage-20261127/`。
