# RTL8125 的 rx missed：16 位回绕，读计数器本身会丢包

2026-12-15 在 RK3588 开发板的 wan0（RTL8125，DPDK r8169 PMD，叠加 `platforms/rtl8125-noncoherent` 补丁）上查明。

## 缺陷

1. **`rx missed` 只有 16 位，满 65536 从 0 重数。** PMD 的 `rtl_get_tally_stats()` 把网卡统计（tally）里的 `rx_missed`
   直接当作 `imissed` 返回，没有累加，而这个字段只有 16 位（`struct rtl_counters` 里的 `u16 rx_missed`）。VPP 的
   `show hardware-interfaces` 里的 `rx missed` 和接口计数 `rx-miss` 都来自它。主线 Linux r8169 也一样，`rx_missed_errors`
   用的也是这个 16 位字段。
2. **高负载时读计数器，网卡会丢包，而且这些丢包哪个计数器都不记。** 每次读 tally 时，PMD 先写 `CounterDump` 让网卡把统计
   DMA 到内存，再轮询寄存器等它完成。接收环接近满时这样做，网卡会额外丢帧：这些帧既不算 `rx frames ok`，也不算 `rx missed`，
   pause 计数也不变（网卡没发 PAUSE）。

后果：

- 丢包超过 65536 时，`rx missed` 的差值只是真实丢包数除以 65536 的余数。
- VPP 用前后两次读数相减来累加 `rx-miss`。如果两次读之间计数器回绕、读数变小，无符号相减会得到接近 2⁶⁴ 的数。这一点只看了代码，
  测试里还没遇到。
- 压测时在开发板上频繁执行 `show hardware-interfaces` 之类会读 tally 的命令，测出的丢包里会混进这些命令造成的丢包。

## 怎么查出来的

测法同 [单 A55 转发开销](rk3588-a55-forwarding-cost.md) 最后一节：发包机用 iperf3 发 64 B UDP（4 条流，`-l 18`，每级 8 秒），
从 LAN 侧经开发板 NAT 到 VLAN 100 上的接收命名空间。CPU2 固定 1.8 GHz。

800 kpps 一级，各段计数（第一轮）：

| 位置 | 包数 |
|---|---:|
| 发包机网口实际发出（`tx_packets_phy`） | 6,400,511 |
| 开发板网卡正常收到（`rx frames ok`，64 位） | 5,990,483 |
| 开发板转发出去（`tx frames ok`） | 5,990,301 |
| 发包机网口实际收到 | 5,989,461 |
| iperf3 报告的丢包 | 411,074 |
| `rx missed` 读数增量 | 17,961 |

网卡收到多少，VPP 就转发多少，`show errors` 里也没有丢包。发出数和网卡收到数之差约 41 万，等于 iperf3 的丢包数，
也等于 17,961 + 6 × 65536 = 411,177。

第二轮测试时每 0.25 秒读一次 `rx missed`，直接看到了回绕（58432→7471、55845→7674、63126→12582 等），共 7 次：
7 × 65536 + 8,166 = 466,918，iperf3 报告丢 466,767。读数增量 8,166 就是当时看到的"只增加约 8 千"。

## 修复尝试一：改用扩展统计里的 32 位 `rx_mac_missed`

RTL8125 的 tally 后半段（偏移 64–191）有一组扩展计数器，其中 `rx_mac_missed` 是 32 位。PMD 已经把这些字段作为 xstats
导出（见 [tally DMA 修复](../history/patches/README-r8169-tally-sync.md)），但当时全是 0。原因是 PMD 没有打开扩展统计。
主线 Linux 在 `rtl_hw_start_8125()` 里用 `r8168_mac_ocp_modify(tp, 0xea84, 0, BIT(1) | BIT(0))` 打开它。

补丁：[r8169-tally-mac-missed-experimental.patch](../history/patches/r8169-tally-mac-missed-experimental.patch)。在
`rtl8125_hw_config()` 里对 MAC OCP 0xEA84 置 bit0、bit1，`imissed` 改取 `rx_mac_missed` 并在软件里累加成 64 位。

结果：扩展统计打开了，`rx_octets`、`tx_octets`、`rdu`、`rx_mac_error` 都有了数。但 800 kpps 一级丢了 432,601 包，
`rx_mac_missed` 一直是 0，所以它统计的不是接收环满造成的丢包。这个方案不可用。

## 修复尝试二：每 10 ms 读一次 16 位计数器，在软件里累计

2.5G 线速下最多约 3.72 Mpps，16 位计数器回绕一次至少要 65536 / 3.72 Mpps ≈ 17.6 ms。每 10 ms 读一次，两次读之间的
16 位差值就是准确的丢包数。

补丁：[r8169-tally-poll-experimental.patch](../history/patches/r8169-tally-poll-experimental.patch)。用 EAL alarm 每 10 ms
读一次 tally（在 `dpdk-intr` 线程上，和 `vpp_main` 同在 CPU1，不占 worker），用自旋锁和 VPP 的统计读取互斥，把 16 位差值
累加成 64 位的 `imissed`。补丁里保留了打开扩展统计。

结果：计数对了，两轮 800 kpps 的 `rx missed` 分别记到 395,031 和 412,755，不再回绕。但转发变差：

| 800 kpps，8 秒 | 不轮询（尝试一） | 每 10 ms 轮询 |
|---|---:|---:|
| 网卡正常收到 | 5,967,720 | 5,418,703 / 5,341,984 |
| 总丢包 | 432,601 | 981,946 / 1,058,162 |
| 其中记为 missed | — | 395,031 / 412,755 |

每轮多出约 59–65 万个哪个计数器都没记的丢包，实收从约 750 kpps 降到约 670 kpps。600 kpps 一级也出现过一次 45 万包的丢包
（平时不丢）。这个方案也不可用。

## 确认原因：原版 PMD 上读计数器就会丢包

换回原版插件，在 700 kpps（平时零丢包）下对比：

| 700 kpps，8 秒 | 丢包 |
|---|---:|
| 不做额外读取 | 0 |
| 开发板上循环执行 `vppctl show hardware-interfaces wan0`（11 秒 2,780 次，约 250 次/秒） | 1,026,483，其中只有 44,524 记为 missed |
| 停掉循环再测 | 0 |

这说明丢包不是补丁逻辑造成的：在负载下读 tally（以及 `show hardware` 顺带做的寄存器访问），会让 RTL8125 丢掉不计数的帧。
要精确计数就必须频繁读，频繁读又会丢包，所以 PMD 里没有精确的修法。VPP 自己隔几秒读一次统计，影响可以忽略。

## 结论和做法

- 线上保持原版 PMD，`imissed` 仍是 16 位快照。上面两个补丁只作记录，不在补丁序列里。
- 算开发板的接收丢包，用"发包端网口实际发出 − 开发板 `rx frames ok`"，不用 `rx missed` 的差值。`rx missed` 只能说明有没有
  接收环溢出，增量超过几万时不能当丢包数。
- 压测期间不要在开发板上频繁执行 `show hardware-interfaces`，也不要让面板或监控高频读取网卡统计。
- 没做的小改进：只在 VPP 平时读统计时顺带做 16 位累计，不加额外读取。这样计数不会倒退，能避开 VPP 端减出 2⁶⁴ 的问题，
  但重载时仍会少算 65536 的整数倍。收益小，暂不做。

两个补丁都基于 DPDK 26.03 加 `platforms/rtl8125-noncoherent/dpdk-patches` 的 0001、0002，之后 `patches/dpdk` 的整套补丁
仍能按顺序打上。在开发板上从线上构建树重建了插件，不带补丁的那一版和线上插件逐字节一致。
