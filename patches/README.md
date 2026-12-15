# 补丁

基于 VPP 26.06，在源码根目录用 `patch -p1` 按 `vpp/series` 的顺序应用。
`dpdk/series` 基于 DPDK 26.03，同样在源码根目录用 `patch -p1` 应用；使用
`platforms/rtl8125-noncoherent/dpdk-patches` 时排在它之后。

`linux/0001-rockchip-opp-coalesce-shared-regulator-votes.patch` 是独立的
Linux 6.1.57 候选补丁，不属于上述 series，也不会自动安装。固定源码基线、
实机重复调用证据和未部署的验证边界见
[A55 同轨电压投票](../docs/rk3588/rk3588-shared-regulator-votes.md)。

`experimental/vpp/0049-dpdk-rx-burst-async-dvfs.patch` 是实验记录，不在 `vpp/series` 里，
安装器不会应用，也不部署到 RK3588 开发板。需要复现时在完整 series 之后单独 `patch -p1`（和 0050、0051
改的文件不重叠）。它在每次 DPDK RX burst 后提交异步升频请求：一次 ≥16 包，或 1 ms 内连续两次 ≥8 包；
独立 SCHED_OTHER 控制线程按 policy 合并请求，最后一次高负载后保持 100 ms，再恢复指定空闲下限。
收包线程不操作 sysfs；默认关闭，显式配置一个 policy。记录请求和写入时间，通过内核 CPUFreq 事件
测量实际生效延迟，不同步采样频率。实现、CLI、观测开销和 RK3588 开发板实测见
[RX burst 异步升频](../docs/rk3588/rk3588-rx-burst-dvfs.md)。后续增加降频前后请求复核及补偿升频，
五段统计、定向 work/sched tracing 和 regulator 等待证据见
[长尾定位](../docs/rk3588/rk3588-dvfs-tail-tracing.md)。
408 MHz 下限加异步升频没有稳定做到突发零丢包（部分长测缺 0.34–0.61%），长尾在内核 regulator/PMIC
路径，也没有整机功耗数据证明省电，所以保留固定最低频率保护，不采用这个补丁。

| 补丁 | 内容 | 硬件相关 |
|---|---|---|
| 0001 | dpdk 插件注册 r8169 驱动，并让它尝试收包中断 | 只有用 RTL8125 时需要 |
| 0002 | WireGuard 接口级 peer 和 show 命令 | 否 |
| 0003 | dpdk 插件 RX 调用上限 64、校验和状态传递 | 否 |
| 0004 | ACL 帧内普通 permit 缓存 | 否 |
| 0005 | TAP RX 回填重试 | 否 |
| 0006 | IPv6 RA 保留 PD 标志 | 否 |
| 0007 | IPv6 ESP UDP 校验和 | 否 |
| 0008 | NAT44-EI：handoff 与重组顺序、端口回滚、会话回收、单 worker | 否 |
| 0009 | FIB：路径复制时保留已删除接口的 DROP 标志 | 否 |
| 0010 | NAT44-EI：in2out 批量查找 | 否 |
| 0011 | NAT44-EI：out2in 的 DHCP 下一跳与 handoff | 否 |
| 0012 | NAT44-EI：会话导出包含外部主机 | 否 |
| 0013 | 插件文件名常量 | 否 |
| 0014 | vppinfra：时钟频率修正改为调整速率，不再跳变时间 | 否 |
| 0015 | IPv6 ND：邻居请求校验目标地址后才学习 MAC | 否 |
| 0016 | tlsopenssl：OpenSSL 3.2 起直接取协商组名（安装器不编译此插件） | 否 |
| 0017 | vlib：同步屏障后空闲 worker 的忙轮询窗口由 500 ms 缩短到 1 ms | 否 |
| 0018 | vlib：有待分发帧或新 handoff 工作时不进入休眠，避免 adaptive 下 NAT 交接拥塞 | 否 |
| 0019 | vlib：发布交接帧与进入休眠使用配对屏障，发布每批帧后检查可合并的唤醒 | 否 |
| 0020 | NAT44-EI：输出 handoff 在 `vnet_buffer2 (b)->unused[4]` 记录收包线程，供 nat-ei-context 交回 | 否 |
| 0021 | NAT44-EI：out2in 与内侧输入 handoff 也记录收包线程（供下载方向交回） | 否 |
| 0022 | vlib：忙碌后跳过 file poll 的轮数可用 `set file-poll busy-loops <n>` 调整（默认 1024 不变） | 否 |
| 0023 | vlib：adaptive 待切换期间出现忙窗口时取消切换，需连续两个空闲窗口才切回中断 | 否 |
| 0024 | dpdk：adaptive 收包中断只在中断状态重新武装，切回中断前的那次调度先武装再收包（依赖 0023） | 否 |
| 0025 | NAT44-EI：输出特性不转换源地址是 NAT 地址池地址的包（VPP 自己发出的，比如回应 WAN 上的 ping），否则回复被换了 ICMP ID 或端口，对方丢弃 | 否 |
| 0026 | ACL：`show acl-plugin acl` 打印完释放输出缓冲，原来每次调用每个 ACL 泄漏一个主堆 vector（RK3588 开发板上每 2 秒轮询时约 3.5 MiB/小时） | 否 |
| 0027 | interface：adaptive 节点一律从轮询开始，由 vlib 自己切到中断态（切换前那次调度让驱动武装中断，见 0024）；原来一个线程上的队列全变成 adaptive 时直接进中断态，r8169 已触发过的一次性中断不再武装，网卡停止收包 | 否 |
| 0028 | 启动日志去噪：mfib 不再给没有 MAC 的接口（local0、WireGuard、TUN）加组播 MAC；dpdk 插件在 PMD 不支持 MAC 过滤（-ENOTSUP）时接受组播地址，端口启动时本来就开了 all-multicast；tap 把旧内核对 `VHOST_SET_FORK_FROM_OWNER` 返回的 EPERM 当作不支持；r8169 系列 PCI ID 不再报 Unsupported PCI device | 否 |

0014–0016 原本只在 RK3588 开发板构建所用的 VPP 源码包里（版本串 `v26.06-1-geth1test`），
2026-11-14 补进本系列。按完整系列打好补丁后，这几个文件与该源码包逐字节相同；
RK3588 开发板上的 libvppinfra 和 libvnet 含有 0014、0015。

VPP 0029 将启动配置前固定的 2 秒等待替换为 Unix 配置完成且主循环已完成
首轮的条件；首轮开始前所有 process 节点均已首次调度，保证 dpdk-process
先创建接口。只修改 libvlib，不改变结构体布局；验证记录见
[RK3588 开发板热重启](../docs/rk3588/rk3588-pmd-warm-restart.md)。

VPP 0030 让 mlx4（ConnectX-3、ConnectX-3 Pro）和 mlx5（ConnectX-4/5/6）支持 interrupt、adaptive 收包模式。原来 `net_mlx4` 和
qede、bnxt 共用一个驱动条目，没有 `.enable_rxq_int`，设置 adaptive 时返回 Unimplemented (-9)。
只加这个标记还不够：mlx4 的队列 fd 是 ibverbs 完成通道，不是 eventfd，事件要用
`ibv_get_cq_event` 取出并确认（PMD 在 `rx_intr_disable` 里做），VPP 原来 `read()` 8 字节
取不走事件，CQ 不再武装，worker 睡下后再也收不到包。补丁加驱动标志 `int_ack_by_disable`：
有事件时通过 `rte_eth_dev_rx_intr_disable` 取走并确认，切回轮询时把它返回的 -EAGAIN
（没有待取的事件）当作成功。136（i5-9300H、ConnectX-3、2 worker／2 队列、NAT44-EI）实测：
空闲时每个 worker 0.9% CPU（轮询为 100%），1 kpps 到 1 Mpps 由中断唤醒不丢包，
满载 7.3–8.1 Mpps 与轮询相同，轮询和 adaptive 可以来回切换。

mlx5 的 `mlx5_pci` 条目同样没有 `.enable_rxq_int`，设置 adaptive 失败，worker 一直 100%。mlx5 PMD
取事件的方式和 mlx4 相同（队列 fd 是 DevX 事件通道，没有 DevX 时是 ibverbs 完成通道；`rx_intr_disable`
取走事件、推进 CQ 的武装序号，没有事件时返回 -EAGAIN），所以同样加上 `enable_rxq_int` 和
`int_ack_by_disable`。2026-12-15 在 ConnectX-4 Lx（x86_64，1 worker／2 队列，只收不发）上实测：
修补前设置 adaptive 报 `unable to set rx-mode`，worker 100%；修补后 adaptive 下 worker 0.20%，
60 秒内端口收到的 33 帧全部由中断唤醒收下（`dpdk-input` 处于 interrupt wait，调用 33 次），
polling、adaptive、interrupt 来回切换时收包数都与端口计数一致。这次只有每 2 秒一帧左右的广播，
没有测高包率下的唤醒丢包和满载吞吐。

VPP 0031 让同一 PCI 设备的几个口分别命名。dpdk 段的 `dev` 块按 PCI 地址匹配，PMD 为这个
地址建的每个口都用它的设置和名字；mlx4 经一个 PCI 功能驱动 ConnectX-3 的两个口，第二个口
因重名被丢掉，而且 `dpdk_lib_init` 直接返回重名错误，排在它后面的设备也不再初始化。不写
`name` 时默认名取自 PCI 地址，同样重名。现在 `name` 可以写成逗号分隔的列表，按 PMD 建口的
顺序（mlx4 是 ConnectX 的口号，即 Linux 的 `dev_port`）命名：`dev 0000:01:00.0 { name port0,lan0 }`；
列表里没有名字的口（包括只写一个名字时的第二个口）记一条 notice 后跳过，不再中断初始化。
单口设备写一个名字时和原来一样。只改 dpdk 插件。面板“系统”页加口时检查插件里有没有这条
notice 的文字，没有就不允许。2026-11-21 在 ConnectX-3 主机上实测：`port0,lan0` 得到两个接口，
`port0` 的 WAN 照常。

VPP 0032 让 admin down 的 DPDK 口也能设收包方式。端口没启动时还没探测过收包中断
（`DPDK_DEVICE_FLAG_INT_SUPPORTED` 在 `dpdk_device_start` 里探测），原来设 interrupt、adaptive
都报 `unsupported op (is the interface up?)`，队列停在轮询；轮询的队列让它所在的 worker
永远不休眠，哪怕这个口收不到包。ConnectX-3 主机上第二个口没接线、down 着，两个 worker
因此 100% 空转（CPU 包 28 W、69 °C，修复后 3.5 W、43 °C）。现在端口没启动时接受设置，
vnet 记在队列上；端口启动、探测完以后按每个队列的方式打开中断，探测不到中断时改回轮询并
记 notice。另外原来每次启动端口都把队列的中断 fd 再加入 epoll 一次（日志里每次 down/up 都有
`epoll_ctl` EEXIST），旧文件也留着；现在停止端口时删除这些文件，fd 属于 PMD，不关闭。
只改 dpdk 插件。2026-11-21 在 ConnectX-3 主机上实测：down 时设的三种方式在 up 后都生效，5 次 down/up
后每个队列只有一个文件、没有 epoll 报错，WAN 口 3 次 down/up 后 worker 休眠时 ping 全部收到。

VPP 0033–0036 让 NAT44-ED 能做多出口，并保持端点无关映射：

- 0033：ED 先拿内网端口当外部端口，同一个内网地址和端口对所有目的地用同一个外部端口（和 Linux 的
  masquerade 一样）。有 worker 时端口空间按 worker 切分，内网端口不在负责它的 worker 的范围里时，原来对每个新目的地
  随机选端口，两个 worker 时约一半的连接变成对称型 NAT。现在把这样的端口折进 worker 的范围
  （`port % port_per_thread`），同一个内网端口总是请求同一个外部端口，被占用时仍退回随机。
- 0034：输出特性开在多个接口上时，ED 本该用绑定在出口接口上的地址池地址。`nat44 add interface address`
  和不带 tenant VRF 的 `nat44 add address` 加的地址原来从不绑定到接口，只按源地址哈希挑一个，客户端可能带着
  另一个出口的地址从这个出口出去，回包全丢。现在把这类地址绑定到拥有它的出口，输出特性优先用绑定的地址。
- 0035：特性排序约束里写了没加载的插件的节点时，VPP 本来就会忽略，但每次启动都打一条警告；本仓库的
  IPsec、WireGuard 排序插件同时写了两个 NAT 插件的节点，只加载一个，每次启动多出十几行。改为 `feature/order`
  类的 debug 日志，默认不打。
- 0036：ED 原来把 VPP 自己从出口发出的包也做翻译。ping 路由器出口地址的回复没有会话，被新建会话并换了
  ICMP 标识（0033 之后折进 worker 范围），对方丢弃；VPP 自己发的 ICMP 差错也一样。现在源地址是地址池地址的
  ICMP 不翻译，和 EI 的 0025 一样。只限 ICMP：VPP 自己的 TCP、UDP 仍要会话，回包才能进来。

有了 0034，ED 按出口选地址，多出口不需要 vpp-firewall 另建地址池（EI 的做法见
[tools/vpp-firewall](../tools/vpp-firewall/README.md) 的“NAT44-EI 多出口”）。

0037–0045 的目的、遇到的问题和 `ip4-local` 的缺陷见 [NAT44：TAP 校验和 offload 与 hairpinning](../docs/nat44-offload-hairpin.md)。

VPP 0046 修 0027 留下的问题：节点设回 adaptive 后可能一直轮询。0027 让 adaptive 节点从轮询开始，
一个线程上最后一个轮询队列改回 adaptive 时，节点要的状态仍是轮询；vnet 只在轮询列表、中断数或
`rxq_vector_poll` 变化时才更新。`rxq_vector_poll` 只在 adaptive 时替换，adaptive → polling → adaptive
后它和原来一样；中断数只有在最后改回的队列索引最大时才变。其余情况跳过更新，节点拿不到
`VLIB_NODE_FLAG_ADAPTIVE_MODE`，空转 100% CPU。启动时按创建顺序设置，最后一个索引最大，不受影响；
面板“系统”页单独切换一个口（不是索引最大的那个）就会触发。补丁比较节点现有的 adaptive 标志。
只改 libvnet。2026-11-26 在 RK3588 开发板上发现，在 ConnectX-3 主机上复现并验证，
切换时间的实测见 [adaptive 收包的切换时间](../docs/rk3588/rk3588-adaptive-switch-timing.md)。

VPP 0047 把 NAT44-EI 和 NAT44-ED 的 worker 交接队列从 64 个元素加到 512 个（`NAT_FQ_NELTS_DEFAULT`），
并修正 vlib 的 frame-queue 跟踪：跟踪数组只有 `FRAME_QUEUE_MAX_NELTS`（64）项，dequeue 时按队列长度
写，队列超过 64 个元素时 `trace frame-queue on` 会写出数组。每个元素装一次入队调用的包，轻载时
常常只有十几个，64 个元素约容一千个包。一个局域网主机的会话都在同一个 worker 上，另一个 worker
把 RSS 分给它的包全部交过去；线速突发到来时，接收方正在唤醒或被 powersave 压在低频，队列满了就按
`congestion drop` 丢掉，表现为 TCP 重传。每个元素约 2.1 KB，每个队列每个线程约多占 1 MB；单 worker
不建交接队列。改 libvlib、nat44_ei_plugin 和 nat_plugin。原因和实测见
[NAT 交接队列（0047）](../docs/worker-idle.md#nat-交接队列0047)。

VPP 0048 给 `abf-input-ip6` 注册错误计数。上游注册这个节点时写的是 `.n_errors = 0`，但 ip4/ip6 共用的
`abf_input_inline` 照样在它上面计 `matched`（1）和 `missed`（2）；它的错误表起点是 0，计数落到全局下标
1、2，也就是错误表里排第一的那个节点。这里的 26.06 构建上那是 `wg4-output-tun-handoff`：每个没命中 ABF 的
IPv6 包都显示成一次 WireGuard `congestion drop`。2026-11-26 在 RK3588 开发板上看到约 267 万次（每秒约 60 次，
那个节点一次都没运行过，同时段 `abf-input-ip6` 处理的包数与之相同）。补丁让 ip6 节点使用和 ip4 相同的错误
字符串，只改 abf_plugin。在 ConnectX-3 主机上验证：从局域网 ping6 路由器 200 次，修补前计到
`wg4-output-tun-handoff congestion drop`，修补后计到 `abf-input-ip6 missed`。

VPP 0050 让 dpdk 插件按 PMD 报告的 `max_mtu` 限制最大帧长。`dpdk_device_setup` 原来只看
`max_rx_pktlen`；virtio 的 `max_rx_pktlen` 固定是 9728，真正的上限是宿主机给的 `host_mtu`（Proxmox VE
默认取网桥的 MTU，1500）。VPP 按 8996 的 MTU（`no-multi-seg` 时 2022）配置，`rte_eth_dev_configure`
拒绝，所有队列建立失败，网卡一直是 `pmd-init-fail`。现在 PMD 报了 `max_mtu`（不是 UINT16_MAX）时，
最大帧长不超过 `max_mtu` 加驱动帧开销；两个值一致的 PMD 不受影响。只改 dpdk_plugin。在 PVE 的 virtio
网卡（`host_mtu=1500`）上验证：修补前起不来，修补后最大帧长 1526，加不加 `no-multi-seg` 都能启动和转发。
`host_mtu` 设成 9000 这类大值时 `no-multi-seg` 仍会失败：VPP 按 26 字节算帧开销，virtio 按 30 字节，
MTU 2022 的帧比 2 KB 的 buffer 多 4 字节。见 [PVE 虚拟网卡上的 NAT](../docs/pve-virtio-nat.md)。

VPP 0051 改接口名时只给有发送函数的设备类改 `<名字>-tx`、`<名字>-output` 节点的名字。没有发送函数的
设备类注册接口时不建这对节点，`tx_node_index` 是 0，`output_node_index` 是 0 或者共用的输出节点，
`vnet_rename_interface` 原来照样改名，改掉的是 0 号节点或共用节点。PPPoE 客户端插件
（[plugins/pppoeclient](../plugins/pppoeclient/README.md)）的 PPPoX 接口就是这种设备类，每建一个都会改名
（`pppoxN` 或 `create pppoe client ... name` 给的名字）。取自插件作者 VPP 分支 `feat/pr-pppoeclient`
的提交 50476c3c8，只改 libvnet。

VPP 0052 让 ABF 在接口删除时摘掉这个接口上的策略。特性弧删接口时清掉它的特性（计数和配置），ABF 却按
sw_if_index 留着挂载记录；之后用同一个下标新建的接口在 `show abf attach` 里还显示旧策略，ip4-unicast／
ip6-unicast 上却没有 `abf-input`，包绕过 ABF，先查挂载记录再挂的程序也不会再挂。2026-11-29 在 RK3588
开发板上，WAN 切换时 vpp-wireguard 为跟随新地址删掉重建一条 WireGuard 隧道（下标不变），隧道客户端本该按
源地址策略经另一个出口走，改走主表从默认 WAN 出去。补丁注册接口增删回调，删除时逐个 detach，只改
abf_plugin。`source-routes.py` 也会在策略列着却没有 `abf-input` 时重新挂上，没有这个补丁时也能修复。

VPP 0054 让 DHCPv6-PD 只在有 RA 状态的接口上更新 RA 前缀。从 PD 组派生的地址可能配在不发路由通告的接口上
（比如 PPPoE），地址照常配置，但不再在这个接口上尝试更新 RA 前缀。

VPP 0055 让 DHCPv6-PD 客户端忽略不含前缀的 Advertise 和 Reply（RFC 8415 18.2.9）。客户端原来采用
第一个到达的 Advertise，不管里面有没有前缀；同一链路上做无状态 DHCPv6 的 dnsmasq（`ra-stateless`）
总是先回一个 NoAddrsAvail、不带 IA_PD 的 Advertise，客户端就选定了它，之后的 Request 和 Renew 都发给它，
永远拿不到前缀。Rebind 发给所有服务器，dnsmasq 同样的 Reply 也会让客户端停止重传。现在不含前缀的
Advertise 不采用；既没有前缀、IA_PD 也不是 NoPrefixAvail 的 Reply 也不采用。2026-12-08 一台 VPP 路由器
接在另一台的 LAN 上，向上一台的 vpp-router-sync 要前缀（`ipv6.downstream_pd`）时发现，只改 dhcp_plugin。

VPP 0056 让 TAP 把只够一段的 GSO 包当普通包发出。`gro_fixup_header` 给每个冲刷出去的流都打 GSO，
gso_size 取第一个 buffer 的载荷；流里只有一个包时（超时冲刷，或后一个包接不上），发出去的就是 gso_size
等于整个载荷的 GSO 包。开了 `gso` 的 TAP 把它写进 virtio 头交给 Linux，`tcp_gso_segment` 不接受不长于
gso_size 的包，凡是 Linux 要软件分段的地方（cake 默认的 split-gso，或不支持 TSO 的设备）都会丢掉它。
不带 PSH 的批量数据段会先留着等合并，单独到达的多半是重传：上传途中 TAP 之后丢了一段，之后每次重传都再被
丢掉，连接一直卡到超时。2026-12-09 从 LAN 经 vpp-host 进 nebula 隧道（cake）上传时发现，下载正常。
现在 TAP 写 virtio 头时，载荷不超过 gso_size 的 GSO 包只带校验和卸载，不带 gso_type。GSO 标记本身要留着：
TAP 的发送节点对收到的包做 GRO，跳过已标 GSO 的包，而冲刷出来的包正是再经这个节点发出。0056 的第一版
（2026-12-09）在 `gro_fixup_header` 里干脆不给单独的包打标记，结果发送节点又把它存回流表，10 µs 后再冲刷，
如此往复：包永远发不出去，持有这个队列的线程也不再睡眠。2026-12-11 RK3588 开发板的 gate-tproxy TAP 上流表 16 项
全被这样占住，worker 在几百 pps 时约 25%。只改 tap_plugin。

VPP 0057 让 GRO 合并出的包带上伪首部校验和。合并后的包标成 GSO、TCP 校验和由下游补算，TAP 发出时带
NEEDS_CSUM；按约定这时 TCP 校验和字段里应是伪首部的和，Linux 或之后分段的一方（开了卸载的 tun，如 nebula）
从它算出每段的校验和。字段里原来留着第一段的完整校验和，于是合并包分出的每一段校验和都是错的。Linux 本机
接收信任未完成的校验和，对端开了卸载的 tun 也可能不查，一直没暴露；会校验的接收方（隧道另一端的 nebula
1.10）丢掉所有合并过的段，2026-12-09 从 LAN 经 vpp-host 进 nebula 上传只有几 kbit/s，对端
`InCsumErrors` 一直涨。现在按合并后的长度写入伪首部的和。

0057 同时修了 `ip/ip_psh_cksum.h` 的 `ip4_pseudo_header_cksum` 和 `ip6_pseudo_header_cksum`：它们按字段填一个
`ip4_psh_t`/`ip6_psh_t`，再当成 u32 数组读回来求和，违反严格别名规则；GCC 12 在 `-O3` 下读到的是初始化时的
零，结果只含源地址和目的地址，没有协议号和长度（RK3588 开发板上实测合并包的字段恒为地址之和）。TAP、virtio、
af_packet、vhost、gso 做校验和卸载时都用它。现在直接把 IP 首部的 16 位字段相加。要重编包含这两个头文件的
目标：libvnet（virtio、pg、gso）、tap_plugin、af_packet_plugin，用到的话还有 cnat 和 vhost。

VPP 0058 让 `vlib_file_poll` 把 epoll 超时向上取整到毫秒。原来把离第一个进程定时器的时间（10 µs 一格）
向下除成毫秒，不到 1 ms 就成了 0，线程不睡、一直轮询 epoll 直到定时器到期。主线程上有两个每 10 ms 醒一次的
进程（`wg-timer-manager` 和 0005 的 `tap-refill-retry`），空闲的主线程每次醒来前都空转最多 1 ms：RK3588 开发板上
没有流量时每秒约 30 万次主循环、占 10–20% 的 CPU（i5 路由器上也是约 10%）。现在定时器最多晚 1 ms 触发。
只改 libvlib。

VPP 0059 让 `tap-refill-retry`（0005）只在有补充失败时运行。它原来不管有没有队列补充失败都每 10 ms 在主线程
醒一次；现在 RX 节点在 `refill_pending` 从 0 变 1 时给它发事件，它平时等事件，只在还有队列待补时每 10 ms
轮询。管理状态 down 的接口的队列也让它继续轮询，因为标志一直置着，接口再 up 时不会有新的事件。只改
tap_plugin。2026-12-10 在 RK3588 开发板上和 0058 一起部署：`vpp_main` 空闲时从 13.2% 降到 3.4%，主循环从每秒约
30 万次降到约 350 次。同日在 RK3588 开发板上用隔离 VPP 跑 `tests/integration/integration_tap_refill_retry.py`
（故障注入构建见 `build_tap_refill_fault.py`）：0 和 2 个 worker 下三轮耗尽后都自动补满、管理 down 期间
耗尽的队列 up 后补满、空闲时进程停在 `event wait`、带待补状态删接口无事；去掉信号的对照构建三轮都卡住，
不为 down 接口轮询的对照构建在 down 一项失败。

VPP 0060 给 DHCPv6-PD 客户端加前缀提示：`dhcp6 pd client <接口> prefix group <组> hint <前缀>/<长度>`。
VPP 原来的 Solicit 只带空的 IA_PD。按 PPPoE 会话分配前缀的运营商每次都给一个新前缀，而 PPPoE WAN 上每次
VPP 重启都是新会话：LAN 重新编址，旧地址作为已弃用地址留在主机上，一天重启多次就占满主机的地址上限
（macOS 16 个前缀、Linux 每接口 16 个地址），LAN 的 IPv6 整个断掉。提示按 RFC 8415 18.2.1 写成 Solicit 的
IA Prefix 选项，两个生存期为 0；服务器能再给就给，给不了就忽略。提示只放进 Solicit（包括前缀过期后重新
Solicit），Request、Renew、Rebind 照旧带租到的前缀；`::/<长度>` 只要求长度。disable 清掉提示，已启用时
再执行一次带提示的命令替换它；Binary API 不变，也不动提示。`show ip6 pd clients` 显示提示。前缀由
`vpp-router-sync` 记在 `/var/lib/vpp-router-sync/pd-hint.json`（`ipv6.pd_hint_file`），PPPoE 新会话
重新初始化 DHCPv6-PD 时带上；没有这个补丁的 VPP 拒绝整行，同步器改用不带提示的命令。只改 dhcp_plugin。
2026-12-15 部署到 RK3588 开发板：不带提示时重启 VPP 后 PPPoE 新会话拿到的是新前缀，带提示后给回了同一个前缀。

VPP 0061 加分页读取 NAT 会话的 API：`nat44_ei_session_page_get`（NAT44-EI）和 `nat44_ed_session_page_get`
（NAT44-ED）。原来只能按用户读（`nat44_ei_user_session_v2_dump`、`nat44_user_session_v3_dump`），一个内网地址的
会话一次全发，每条一个 details 消息，期间 worker 停在屏障处；socket 传输每条消息单独写一次 socket，A55 上
每条约 2 µs，一个有 12000 条会话的客户端就让转发停约 23 ms。想限制停顿只能整个跳过这种客户端，而且一个用户的
会话链表按 LRU 排列、每个包都把会话移到末尾，没法从中间接着读。新消息按会话池顺序返回，每次最多 1024 条，全部
放在一条回复里，并给出下一页的线程号和池下标（读完时为 ~0）。会话存在期间池下标不变，所以一轮读取中一直存在的
会话恰好读到一次，期间新建或释放的可能读不到。ED 不返回已超时、尚未释放的会话。回复先计数再按实际大小填写，
都在屏障内。原有消息不变。要重编 nat44_ei_plugin 和 nat_plugin。2026-12-15 在 RK3588 开发板上（NAT44-EI）验证：
约 12300 条会话时，旧的按用户读取最长停 22.8 ms、合计 25 ms；分页读取每页 1024 条最长 0.31 ms，读完一轮合计约
3 ms；两种读法读到的会话完全相同，没有重复。曾试过每页仍用流式 details 消息，每条一次 socket 写，1000 条一页
要停 5.6 ms，合计比按用户读还多一倍，所以改成一条回复带一页。ED 只在编译时检查过。

2026-12-10 `vpp-router-sync` 和 `source-routes.py` 改用一条常驻 CLI 连接（`routersync/vppcli.py`，不再每条
命令起一个 vppctl），部署到 RK3588 开发板。曾试过让 `wg-timer-manager`（每 10 ms）和 ip4/ip6 full reassembly 过期扫描
（各每 50 ms）只在有事可做时醒来，合计只省约 0.5% 的一个 A55 核；前者依赖 vppinfra 时间轮的内部细节，后者
依赖重组只在一处、持锁创建，升级后都可能悄悄失效（定时器算错、重组不再过期），所以都放弃了。主线程剩下的
唤醒主要是这三个进程、`api-rx-from-ring` 处理的 API 消息（约 28 次/s，来自每次轮询都新建 API 连接的
`vpp-wireguard` 和 `vpp-firewall`）和每次主循环都跑的 pre-input 节点。

VPP 0037（NAT44-ED）和 0038（NAT44-EI）让 NAT 正确改写"校验和未完成"的包。TAP 打开
`csum-offload` 或 `gso` 时，Linux 自己发出的 TCP/UDP 带 `NEEDS_CSUM` 进入 VPP，L4 校验和
字段里只有伪首部的和（未取反），由下一个 TAP 或网卡补全。NAT 原来把它当完整校验和做增量
更新：地址增量方向反了，端口和 MSS 的增量本不该加也加了；EI 的 hairpinning 改端口时还把
UDP 字段清零，丢掉了伪首部。从 TAP 或没有校验和 offload 的网卡发出时会被重写或软件重算，
看不出来；交给按字段原值计算的网卡（DPDK 只给 Intel 驱动重写伪首部）时发出错误的校验和。
现在这类包只把地址增量按正确方向加进字段，端口和 MSS 不加（MSS 选项照样改写）；这时 UDP
字段为 0 也要更新（是和，不是"没有校验和"）。ICMP 差错报文里的内层包总是完整校验和，照旧。
不带标志的包路径不变，只多一次缓冲区头部的标志判断。ED 只改 `nat_6t_flow_ip4_translate`
一处；EI 改 in2out 和 out2in 的慢路径、双包和单包快路径，以及 hairpinning，只改各自的
NAT 插件。

`tests/integration/integration_nat44_partial_checksum.py`（root）在独立的 VPP 里用两个带
校验和 offload 的 TAP 测 in/out 和输出特性两种接法：静态映射改端口、MSS 钳制改 SYN，回包
测 out2in。`pcap trace rx tx` 在 TAP 重写字段之前抓包，每个发出的包按它收进来时的样子判断：
Linux 并非每个包都留部分校验和（有些纯 ACK 带完整校验和），收进来是部分的，发出时必须等于
翻译后的伪首部和，收进来是完整的，发出时必须仍是完整校验和；再关掉 Linux 的 TX checksum
各测一遍。有 inside 接口时（`inout`、`mixed`）还测 hairpinning，依赖 0039、0040。2026-11-25
在 ConnectX-3 主机上：带 0037–0044 的 ED、EI 在 `inout`、`output`、`mixed`、`hairpin` 四种接法、Linux 校验和
offload 开和关下全部通过；它上面装的不带这些补丁的插件第一个 SYN 就失败（字段 `0xf94c`，
应为 `0xfe2e`），关掉 offload 时 hairpin 的 TCP 连不上。

VPP 0039（NAT44-EI）和 0040（NAT44-ED）修 hairpinning：从局域网访问路由器外网地址上的
端口映射（比如局域网设备用公网地址访问自己的端口转发）。上游 26.06 和当前 master 都有这两个
问题，与本项目其他补丁无关。

- EI：in2out 把源地址换成外网地址后，包按目的地址进 `ip4-local`，应由 `nat44-ei-hairpinning`
  改写目的地址。EI 把这个节点挂在 `local0` 的 `ip4-local` 特性链上，`ip4-local` 按
  `ip.rx_sw_if_index` 选特性链，但这个字段只在源地址检查里赋值，而带 `VNET_BUFFER_F_IS_NATED`
  的包跳过这一检查，字段里是和它共用内存的分片重组数据，特性链落在不存在的接口上，包被
  punt（`ip4-local: unknown ip protocol`）。0039 在 in2out 标记 `IS_NATED` 的地方把这个字段
  设成 `local0`。
- ED：hairpin 会话的 o2i 流把回包的源地址改回外网地址，却没把源端口从内部端口改回映射端口，
  客户端收到来自内部端口的回包后丢弃。0040 补上源端口改写；非 hairpin 时它等于原端口，
  不起作用。

只改各自的 NAT 插件。两者都只在有 inside 接口时生效：只有输出特性（安装脚本现在的配法，
`set interface nat44 out <WAN> output-feature`）时，发往外网地址的包不经过 in2out，VPP 不做
hairpinning，有没有这两个补丁都一样。在输出特性之外把局域网接口也设成 inside（测试的
`mixed`）时，EI、ED 的 hairpin 和普通出站都通过了测试，但 2026-11-26 在 ConnectX-3 主机上实测，这样做
NAT 吞吐从约 6.8 Mpps 降到约 3.0 Mpps：局域网流量在入口转换一次，到出口的输出特性又处理一次，
而且输出特性的 worker 交接按源地址选 worker，源地址都成了同一个外网地址，全部压到一个 worker
上。所以不用 `mixed`，改用 0043/0044 的 hairpinning 接法。

VPP 0041（NAT44-EI）和 0042（NAT44-ED）调整 inside 接口上 NAT 的位置：in2out 一侧的特性
（EI 的 `nat44-ei-in2out`、`nat44-ei-in2out-worker-handoff`、两个 classify；ED 的
`nat-pre-in2out`、`nat44-ed-in2out`、`nat44-in2out-worker-handoff`、两个 classify）排到
`abf-input-ip4` 和 `dns-intercept-ip4` 之后。原来 NAT 在前，局域网设为 inside 后，源地址
先被改成外网地址，按局域网源地址匹配的策略就失效了：2026-11-25 在 ConnectX-3 主机上把 `loop0` 设成
inside 后，Gate 的 DNS 劫持（ABF，ACL 匹配源 `10.61.30.0/24`）不再生效，局域网 DNS 直接发往
公网解析器，没有任何报错。调整后被 ABF 重定向的流量不经过 NAT，和只有输出特性时一样；其余
流量照常转换，out2in 不变。这两个名字只用于排序，不要求加载对应插件。测试里有 inside 接口时
检查 ABF 重定向收到的是客户端自己的地址：没有 0041 的 EI 在 `inout`、`mixed` 下失败；没有
0042 的 ED 在 `inout` 下失败，`mixed` 下 ED 本来就不转换经输出特性出口离开的被重定向流量，
有没有 0042 都通过。

VPP 0043（NAT44-EI）和 0044（NAT44-ED）让不是 inside 的局域网接口也能 hairpin：
`set interface nat44 ei hairpinning <接口> [del]`（ED 为 `set interface nat44 hairpinning`），
查看用 `show nat44 ei hairpinning interfaces`（ED 为 `show nat44 hairpinning interfaces`）。它在
接口的 `ip4-unicast` 上加一个分类节点（排在输入 ACL、分片重组、dns-intercept 和 ABF 之后），
只把 hairpin 能找到目的地的 TCP/UDP 送进 in2out：EI 是命中 out2in 会话或非恒等的静态映射，
ED 是命中非恒等的静态映射，或者目的是地址池地址且属于已有的流（hairpin 会话里内部服务的回包）。
其余流量原样放行，发往外网地址的其他流量（比如 ping 路由器外网地址）也不受影响。ICMP 和非首个
分片不做 hairpin；在 inside 接口上启用会被拒绝。EI 的 in2out 转换后直接去 `ip4-lookup`，hairpin
的目的地址由 `ip4-local` 的 `nat44-ei-hairpinning` 改写，依赖 0039；ED 的 in2out 自己改写两个
地址，依赖 0040，ED 的分类节点是 `nat-default` 的 sibling，因为 ED 的 in2out 按 `nat.arc_next`
走下一跳，编号必须在同一张下一跳表里（最初没这样做时 in2out 按错的编号循环，堆耗尽）。
2026-11-26 在 ConnectX-3 主机上（2 个 worker，`loop0` 开 hairpinning，WAN 输出特性，Gate DNS 劫持，
WireGuard 和桥接出口）：DNS 劫持、各出口、hairpin 和外部访问端口转发都正常；TRex 64 字节 UDP
在 6 Mpps 以内与只有输出特性时相同，饱和点约 6.2 Mpps（只有输出特性约 6.8 Mpps），是每个
TCP/UDP 包两三次哈希查找的代价。安装脚本和面板还没有接上这个命令。

```sh
sudo python3 tests/integration/integration_nat44_partial_checksum.py --nat ed|ei \
  --plugins <含 nat_plugin.so 或 nat44_ei_plugin.so 的目录> [--vpp /usr/local/bin/vpp] \
  [--system-plugins /usr/local/lib/vpp-router/vpp_plugins] [--mode inout|output|mixed]... \
  [--offload on|off]... [--dump]
```

DPDK 补丁：

| 补丁 | 内容 | 硬件相关 |
|---|---|---|
| dpdk/0001 | r8169 PMD 收包中断（VPP 的 interrupt、adaptive 收包模式） | RTL8125/8126/8127、RTL8168 |
| dpdk/0002 | 扩展到最多 4 个 RX 队列，各自使用 eventfd | RK3588 开发板的 RTL8125 四队列已实测 |
| dpdk/0003 | NetVSC 单通道 RX 中断、UIO/eventfd 中继、MTU 重建和防丢唤醒握手 | Hyper-V 合成网卡，1 RX/1 TX，无 VF |
| dpdk/0004 | NetVSC 全组播切换保留混杂接收，修复桥接 BVI/TAP 单播被过滤 | Hyper-V 内部交换机 LAN |
| dpdk/0005 | r8169 全组播模式真正接收组播帧（原来只填组播哈希，没打开 AcceptMulticast） | RTL8125/8126/8127、RTL8168 |

DPDK 0005：r8169 PMD 的接收过滤只开 `AcceptBroadcast | AcceptMyPhys`，`allmulticast_enable` 只把组播哈希
（MAR）填满，没有打开 `AcceptMulticast`，哈希根本不起作用：没开混杂模式的网口收不到任何组播，IPv6 的 RA、
邻居请求、发往 ff02::1:2 的 DHCPv6 都收不到（广播的 ARP、DHCPv4 照常）。原来只有混杂模式会打开这一位，所以
单网口 VLAN 中继（WAN 开混杂）的设备看不出来。2026-12-08 一台 WAN 独占一个 RTL8125 网口的设备上发现：SLAAC
只靠回应 RS 的单播 RA 拿到地址，VPP 自己每 10 秒的组播 RA 收不到，IPv6 默认路由一直是 drop。现在全组播
开启时一并打开 `AcceptMulticast`，关闭时（不在混杂模式下）一并清掉。

VPP 0053 允许 NetVSC 探测 RX 中断，配合 DPDK 0003 使用原生 eventfd 确认路径。
可控时序、MTU 重建、实机模式切换和 VPP 路由验证见
[NetVSC 自适应收包](../docs/hyperv-netvsc-interrupts.md)。

DPDK 26.03 的 r8169 PMD 只有链路中断。它沿用旧的中断映射，所有中断都走第一个向量，
由 DPDK 中断线程读取，没有可以交给应用的队列向量。补丁给 RX 队列建一个 eventfd，
队列处于等待中断状态时，中断处理函数写这个 eventfd 唤醒 VPP；中断是一次性的，
VPP 下次等待时重新打开。0002 将此机制扩展到最多 4 个 RX 队列，其他队列使用
16 位 IMR1/ISR1 寄存器组。中断到来时唤醒所有已启用中断的队列，避免收包路径
提前清除状态造成漏唤醒；可能有额外的空轮询。单队列网卡仍使用原寄存器。
2026-11-14 已在 RK3588 开发板的 RTL8125 上部署 4 RX 队列和 4 worker，逐队列单独启用
中断时均观察到硬件 IRQ 增长与实际收包。轻载 CPU、验证范围及限制见
[多队列实测记录](../docs/rk3588/r8169-multi-queue-interrupts.md)。
不打这个补丁时，VPP 0001 的 `.enable_rxq_int` 也只是探测失败后保持轮询。

源码包 SHA-256（`deploy/install/vpp-router-install.sh` 用这两个地址和哈希）：

| 文件 | 地址 | SHA-256 |
|---|---|---|
| VPP v26.06 | `https://github.com/FDio/vpp/archive/refs/tags/v26.06.tar.gz` | 9541cb9fc889b963f537117907e16b8e37339d3446bad71cdf9e7d05622db990 |
| DPDK 26.03 | `https://fast.dpdk.org/rel/dpdk-26.03.tar.xz` | 84989202bbe0fbaeeb62f8fdc63f691880ac0b66cd0dc64c167843c59db29d2c |

2026-11-12 下载核对过，与 N1 构建时记录的哈希相同。

0009 的背景和曾经发生的回归见 [docs/fib-path-copy-fix.md](../docs/fib-path-copy-fix.md)。重建 libvnet 时必须包含全部补丁，安装器会校验 libvnet 哈希。

树外插件补丁随源码存放在对应的 `../plugins/` 子目录，不加入上游 VPP 的 `vpp/series`：

| 补丁 | 内容 | 应用位置 |
|---|---|---|
| [nat-ei-context-invalid-next.patch](../plugins/nat-ei-context/nat-ei-context-invalid-next.patch) | context-enter/exit 校验下一跳索引；非法包丢弃、计数并限频记录 | 本仓库旧版本源码根目录 |
| [nat-ei-context-cursor-check.patch](../plugins/nat-ei-context/nat-ei-context-cursor-check.patch) | context-exit 校验特性链游标位置；错位包丢弃并计数 | 已应用上一个补丁的源码根目录 |

当前插件源码已包含这些修复。构建、部署和回归测试说明见
[nat-ei-context README](../plugins/nat-ei-context/README.md#invalid-feature-next-indices)。
