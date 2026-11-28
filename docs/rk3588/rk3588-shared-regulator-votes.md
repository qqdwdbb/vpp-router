# A55 同轨电压投票与同电压快速路径

2026-11-27，NanoPi R6S / RK3588，运行内核 `6.1.57 #27`。
最初完成未修改内核的函数调用计数，随后按要求通过 kexec 一次性部署了候选补丁，
取得同源码对照的调用计数和切频延迟。当前已回到原生产内核；**用户确认测试期间
网络一直中断，最终由用户拔电重插恢复，自动恢复未保障网络恢复**。没有完成补丁后的
RX/NAT 丢包验证，也没有整机功耗数据。已停止所有启动试验。
结果与恢复记录见[部署实测](rk3588-shared-regulator-deployment.md)。

## 实机证据

CPU 与 memory 是两个逻辑 consumer，均指向 `vdd_cpu_lit_s0`。
已读取的 A55 OPP 中，两份 supply 的 min/target/max 相同；408 与 600 MHz
均为 675000/675000/950000 µV，1.8 GHz 为 925000/925000/950000 µV。

使用 userspace governor，在 CPU6 的同步 sysfs 写调用内计数；函数 tracer
只跟踪该 writer PID，频率事件保留 CPU0。电压与频率读回在计时区间之外。
三组各尝试 10 次，只纳入 trace 中请求前确为 408 MHz、读回符合预期、
写入成功且写区间内恰好一次 OPP callback 的样本。trace 无丢事件。
原始 trace、CSV、过滤结果与 metadata 在
[measurements/regulator-calls-20261127](measurements/regulator-calls-20261127)。

| 每次有效请求的调用次数 | 408→1800，正常电压 | 408→1800，第三方保持 925 mV | 408→600，同 OPP 电压 |
|---|---:|---:|---:|
| 有效样本 / 尝试 | 10/10 | 7/10 | 7/10 |
| `regulator_set_voltage` | 2 | 2 | 2 |
| `regulator_lock_dependent` | 2 | 2 | 2 |
| `regulator_balance_voltage` | 2 | 2 | 0 |
| `_regulator_do_set_voltage` | 2 | 2 | 0 |
| `rk806_get_voltage_sel_regmap` | 6 | 6 | 0 |
| `rk806_regulator_is_enabled_regmap` | 2 | 2 | 0 |
| `rk806_set_voltage` | 2 | 2 | 0 |
| `rk806_spi_bus_read` | 2 | 2 | 0 |
| `rk806_spi_bus_write` | 1 | 0 | 0 |

未纳入的样本保留在 `calls.csv`：存在 trace 中请求前已不在低频、预读并非
408 MHz、或结束读回变成 1608 MHz 的情况。它们提示实验期间还有其他调频活动；
不能仅凭更早的 `before_khz` 读回认定本次发生了 408→目标频率切换。
function tracing 会引入开销，这批数据用于确认调用次数，不用于与未插桩延迟比较。

## 为什么“电压不变”仍查询

需要区分 consumer 请求不变与最终物理电压不变。

408→600 的 consumer 请求完全相同，已有 `regulator_set_voltage_unlocked()`
快速返回，因此没有 balance、PMIC 查询或写入。锁仍在其外层，保护投票状态与
依赖关系；本次没有把读取可变 consumer 状态挪到锁外。

第三方保持 925 mV 时，CPU/memory 的请求仍从 675 mV 变为 925 mV。
每份投票更新都会重新 balance，不能因为最终电压不变就丢弃这些约束。
RK806 使用自定义 `.set_voltage` 与 `.get_voltage_sel`，不是通用
`.set_voltage_sel` 路径。VSEL 查询走 regmap 缓存，没有对应的实际 SPI 读；
真实 SPI 读出现在 enable 状态检查后。固定电压时，两个 set 回调均未产生
SPI 写，已有 `regmap_update_bits()` 避免同值写入。

因此没有添加全局电压缓存，没有跳过最终一次 enable 检查，也没有修改
RK806 的 DVS 切换或电压稳定等待。可证明的重复项是同轨两份相同目标投票
导致的第二次锁定、balance 和随之产生的状态查询。

## 候选修改

[0001-rockchip-opp-coalesce-shared-regulator-votes.patch](../../patches/linux/0001-rockchip-opp-coalesce-shared-regulator-votes.patch)
增加 `regulator_set_voltage_pair()`：

- 两个 handle 必须属于同一 rdev；一次 dependent lock 内更新两份 consumer vote，
  复用原有 helper 对所有 consumer、provider 和耦合约束求交并 balance 一次。
- 若第一个 handle 的请求已相同而第二个有变化，交换处理对象，避免原有单 consumer
  快速返回吞掉第二份更新。两份均无变化时保留无硬件操作的快速路径。
- 验证或驱动出错时恢复两份软件 vote。与现有 API 一样，不承诺失败后的硬件原子性。
- Rockchip 仅在两份 min/target/max 完全相同且同轨时调用；保留 triplet
  的 target 优先、失败后尝试 min 的语义。独立轨、不同请求或不可调 provider
  继续使用原有逐份更新顺序。恢复电压不会覆盖原始失败码。
- 升频的 memory→CPU→read-margin、降频的 read-margin→CPU→memory
  顺序对独立轨不变；时钟 prepare/disable 逻辑不变。

候选设计预期把本次同轨转换的两次 balance 合并为一次，并减少随之发生的一次 enable
查询；后续[部署实测](rk3588-shared-regulator-deployment.md)已确认调用次数变化。最终一次 PMIC 查询
以及真正需要的电压转换、等待仍保留；不能据此声称解决全部毫秒长尾。

## 源码基线与验证边界

候选基于 FriendlyARM 的 Linux 6.1.57 固定提交
[`8009295ddb023a48e19dcacd0058760bf03497e7`](https://github.com/friendlyarm/kernel-rockchip/tree/8009295ddb023a48e19dcacd0058760bf03497e7)
（`nanopi6-v6.1.y_rt16`）。板上未提供完整构建源码或对应 Git revision，
所以**不能认定该提交就是运行内核 #27 的精确源码**；也没有启用 RT 配置。
补丁独立于 VPP/DPDK series，不会由安装器自动应用。

验证已完成：

- 在上述固定基线以 `patch --fuzz=0 -p1` 应用。
- 使用板上 `/lib/modules/6.1.57/build` 的实际配置与头文件编译完整修改后的
  `drivers/regulator/core.o` 和 `drivers/soc/rockchip/rockchip_opp_select.o`。
  GCC 12.2，原内核使用 GCC 11.3，存在编译器版本提示；不是完整内核链接验证。
- 测试提取补丁中的实际 pair 和 Rockchip helper，在 ARM64、x86 Linux 及本机
  运行 15 个语义场景，均通过 `-O2 -Wall -Wextra -Werror` 与 ASan/UBSan。
  覆盖第三方 floor/upper bound、两份 vote、同请求、首份无变化、范围裁剪、
  失败回滚、target→min 重试、不可调 provider、不同轨与不同约束的顺序。
  这些边界 mock 不替代内核并发、耦合 regulator 或实际 PMIC 验证。
- 分析器测试覆盖按 PID/写入区间过滤、失效低频预检和 trace 丢失拒绝统计。

本节描述部署前的验证阶段，当时没有替换、重启或热补丁运行内核。实验恢复至原有 `schedutil`、
`scaling_min_freq = scaling_max_freq = 1800000`，异步 DVFS controller disabled；
临时 925 mV 投票模块已卸载，私有 trace instance 已清理。
远端记录保存在 `/var/lib/vpp-router/backups/pre-regulator-review-20261127/`。

下一阶段需要用与板上发行包对应的完整源码构建可恢复的测试内核，复测三组调用计数，
再测未插桩切频分布及 300 kpps 冷突发丢包。整机功耗仍需外置测量设备。
