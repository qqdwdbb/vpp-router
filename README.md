# VPP software router

基于 [VPP](https://fd.io) 和 DPDK 的软路由：VPP/DPDK 补丁、树外插件、从源码安装的脚本、网页管理面板、按域名和目的网段的策略路由，以及配套的测试和压测工具。基于 VPP 26.06、DPDK 26.03。

## 工作原理

一句话概括：VPP 负责转发，Linux 上的服务负责编排，Gate 解析 DNS，按目的域名和目的 IP 决定路由。下面以单网口开发板的单臂部署为例，地址均为示例。

### 物理拓扑

![物理拓扑](docs/network-physical.svg)

路由器只有一个网口 `port0`，接到支持 VLAN 的交换机的 trunk 口：局域网的帧不打标签，WAN 的帧带 VLAN 100 标签，光猫接在交换机 VLAN 100 的 access 口上。有两个以上网口的设备可以 WAN、LAN 各接一个口，不用 VLAN。

管理口是可选的，正常运行不需要，主要在运行安装脚本时用；有屏幕或串口调试口时也用不着。要接的话（单网口开发板可以用 USB 网卡），它由 Linux 直接持有，不经过 VPP，建议把它接在局域网（VLAN 1）上，设成和局域网同网段的静态 IP（比如 10.61.30.3），不配网关。这样即使 VPP 停了、`lan0` 联系不上，局域网里的电脑也不用改接线、不用改地址，直接 SSH 到这个地址就能登录 Linux。DHCP 只在 `lan0` 上提供，不会在管理口上多出一个 DHCP 服务。

### 逻辑拓扑

![逻辑拓扑](docs/network-logical.svg)

`port0` 不打标签的部分加入 VPP 的网桥 `bd1`，局域网 `10.61.30.0/24` 的网关是 `loop0` 的 `10.61.30.1`；子接口 `port0.100` 是 WAN，经光猫上网；另有一条 WireGuard 隧道 `wg1` 连到 VPS。Linux 通过 TAP 接到 VPP：`vpp-host` 是 Linux 在局域网上的接口（`lan0`，`10.61.30.2`），上面运行 Gate、dnsmasq 和管理面板；`gate-tproxy` 和 `tap-tun0` 把流量交给 Linux 上的 sing-box 和 OpenVPN 隧道 `tun0`，VPP 不支持的协议就这样接进来。常规转发由 VPP 完成，代理或 Linux 隧道出口的流量经 TAP 交给 Linux 处理；DNS、DHCP 和管理面板等本地服务也运行在 Linux 上。

### 推荐部署

![推荐部署](docs/network-recommended.svg)

设备有两个网口时，推荐这样接：

- 一个网口（`port0`）交给 VPP，以 802.1Q trunk 接到交换机，同时承载 LAN（不打标签）和 WAN（VLAN 100）。
- 另一个网口（`port1`）留给 Linux，接到交换机 VLAN 1 的 access 口，和局域网设备在同一个网段。
- 局域网的网关地址直接配在 `port0` 上，不建网桥。
- 安装时在“Linux 的 LAN 接口”一步选“Linux 用自己的网卡”，再选 `port1`。安装器发现 VPP 只剩一个 LAN 接口，就不建网桥，见 [安装说明](deploy/install/README.md)。

这样部署的理由：

- **转发更快。** 单网口部署里，局域网的包要先进网桥 `bd1`，经 MAC 学习、按 MAC 查表，再交给 BVI `loop0`，然后才开始三层转发。这三个二层节点（`l2-input`、`l2-learn`、`l2-fwd`）约占整条转发路径的 11.5%，而且开销分散，没有哪个配置能单独省掉。只有一个 LAN 接口、Linux 也不挂 TAP 时，网桥本来就用不着。在 RK3588 开发板（单个 A55 小核 1.8 GHz）上，用同一套完整生产配置做 64 B 小包 NAT 饱和转发：10k 流从 658.7 kpps 提高到 734.6 kpps（+11.5%），单流从 674.8 kpps 提高到 757.2 kpps（+12.2%）。测量见 [RK3588 开发板单 A55 转发开销](docs/rk3588/rk3588-a55-forwarding-cost.md)。
- **Linux 不依赖 VPP。** `port1` 由 Linux 内核直接持有，VPP 停止、重启、升级甚至崩溃时，本机仍在局域网上：SSH 不断，dnsmasq 照常发 DHCP 租约，不用另接管理口：这个网口就是 Linux 在局域网上的接口，兼做管理口。
- **本机程序的流量走网卡硬件。** sing-box 连代理服务器、系统更新等 Linux 自己发出的流量走 `port1` 的网卡硬件，不经 VPP 的 TAP 和 vhost 线程。RK3588 开发板上 sing-box 2.5G 上传时，少用约 35% 的 CPU。
- **一个 VPP 网口就够。** 下载时 WAN 的包从 `port0` 收进来、LAN 的包从 `port0` 发出去，正好占全双工的两个方向，互不抢带宽。上传也一样，只有上下行同时跑满时才会共享。VPP 的单个 worker 也只需轮询一个网口。

注意事项：

- 交换机要支持 802.1Q VLAN。连接路由器的端口最好关闭流控（PAUSE 帧）：RK3588 开发板在 2.5G 满速上传时卡顿，原因就是交换机流控。
- `port1` 的地址和默认路由由 `vpp-router-ctl` 在 VPP 每次启动后用 `ip` 命令设置。不要再让 DHCP 客户端、NetworkManager 或 ifupdown 管理它。
- 有三个网口时，WAN 可以单独用一个口直连光猫，交换机就不需要 VLAN；LAN 和 Linux 仍按上面的方式接。
- 局域网有不止一个 VPP 网口（比如多个 LAN 口直连设备）时，仍要用网桥，安装器会自动建。

### Gate：按目的域名和 IP 决定路由

Gate 当前通过 VPP 的目的地址路由实现分流。规则有两种：按目的 IP 或网段的规则不依赖 DNS，Gate 直接写进 VPP 的路由表；按域名的规则依赖经过 Gate 的 DNS 查询。启用 DNS 接管后，已配置接口和来源网段发往任意 DNS 服务器的 TCP/UDP 53 查询由 VPP 的 `dns_intercept` 插件（没有时用 ABF）送到 Gate；DoH 和 DoT 不在此接管范围内。

使用真实 IP 解析时，Gate 向上游查询，域名命中规则后先通过 Binary API 把解析出的地址写进 VPP 的路由表，确认生效后才把应答发回客户端；写入失败就返回 SERVFAIL。客户端拿到地址时，路由已经就绪，第一个包就会走相应的 `wg1`、代理或 `tun0` 出口。未命中规则的地址按现有路由表转发，在本例中经默认路由出 `port0.100`。

代理支持真实 IP 和 Fake-IP 两种模式。Fake-IP 模式下，地址池（例如 IPv4 的 `198.18.0.0/15`）的路由在启动时安装，DNS 返回池内地址，代理收到连接后还原为域名；真实 IP 模式下则把实际目的地址的流量送到代理。VPP 重启后，Gate 会重新下发其管理的路由。

## 开发背景

### Linux 内核网络栈的性能上限

普通软路由用 Linux 内核转发：网卡中断触发 softirq，每个包分配一个 `sk_buff`，依次经过 netfilter、conntrack 和路由查表。每个包的固定开销很大，小包多、连接多时，瓶颈是每秒能处理的包数，而不是带宽：

- GRO、flow offload（SFE 等）主要对大包 TCP 有效，对小包、UDP、新建连接和大量并发会话帮助有限。
- 加 CPU 不能线性提高转发能力。RPS/RSS 会把流量分到多核，但同一条流仍在一个核上，conntrack 查表的缓存未命中也随会话数增加。
- 低功耗 ARM 板子的单核性能和缓存都小，同样的每包开销更早成为瓶颈。

### VPP + DPDK：性能高，但不好用

VPP 在用户态轮询网卡，一次处理一批包（向量处理），按节点图依次处理每一批，指令和数据缓存命中率高，单核就能达到每秒数百万包。代价在易用性、硬件支持和资源占用几方面，和成熟的 OpenWrt 生态相比差距明显：

- **管理方式自成一套，学习负担大**：VPP 只能用自己的 `vppctl` 命令行和 Binary API 控制，用不了 `ip`、`nft`、`uci` 这些熟悉的工具，也没有 LuCI 那样的网页界面，命令语法要去查源码和文档。交给 DPDK 的网卡从内核里消失，Linux 上的工具都看不到，DHCP、DNS 和管理流量要另外接 TAP 回 Linux。配置也不持久：启动时执行一份 CLI 文件，运行中改的地址、NAT 映射、ACL 和路由，VPP 一重启就丢。
- **缺少配套，尤其是基于 DNS 的分流**：OpenWrt 上装个软件包就有的防火墙、端口转发、WireGuard、监控，在 VPP 上都要自己下发、自己保存、重启后自己恢复。OpenWrt 上常用 dnsmasq + ipset/nftset 按域名把流量导到隧道或代理，VPP 没有对应的工具：它的 FIB 表、ACL 和 ABF 只能按地址选出口，没有"这些域名走隧道""这台设备走代理"这类规则，也没法直接和 sing-box 这类代理配合。自己实现的话，要在 DNS 应答之后通过 API 下发路由，还要保证应答释放前路由已经生效、VPP 重启后路由能恢复。
- **网卡支持偏向服务器**：DPDK 的原生驱动主要面向 Intel、Mellanox 这类服务器和数据中心网卡。家用设备和开发板常见的 Realtek 网卡、SoC 板载网卡，驱动很少或者没有，有驱动的也常缺少收包中断这类功能。不支持的网卡只能退回 AF_PACKET，性能会大打折扣。
- **轮询一直占满 CPU**：VPP 默认轮询收包，每个 worker 线程长期占满一个 CPU，CPU 一直运行在最高频率。家用路由大部分时间流量很小，这些 CPU 时间绝大多数都在空转，白白耗电发热。

这个项目要解决的就是这几点：用安装脚本、网页面板和 Gate，让 VPP 软路由用起来接近 OpenWrt；为家用和开发板常见的网卡补上驱动和收包中断；用 worker 休眠让它在轻载时不再空转；同时保留 VPP 的转发性能。

### 硬件支持

**CPU 架构**
- 安装脚本支持 x86_64 和 aarch64。aarch64 只编通用版本，不编 VPP 针对服务器 CPU 的变体（如 `neoversev2`）。
- 大小核：2026-12 在同一套完整生产配置下实测，RK3588 的 A55 小核（1.8 GHz）64B NAT 转发率约为 A76 大核（2.256 GHz）的 35%（0.74 对 2.08 Mpps）。单个 A55 worker 配合自适应收包已足以满足小型网络的需求，小包转发率要求更高时再把 worker 放到大核上。
- 非一致性 DMA：RK3588 这类 ARM SoC 上，PCIe 网卡的 DMA 不维护缓存一致性，驱动必须自己做缓存维护。上游 r8169 PMD 不做，不能直接用，要换成 `platforms/rtl8125-noncoherent` 里的 PMD。
- 多核扩展：NAT44-EI 按源 IP 选 worker，网卡 RSS 按五元组分队列，单个源 IP 的大量流会频繁跨核转交，多 worker 不一定更快。
- 小内存：内存小于 3 GB 时只编译所选网卡需要的 PMD；更小的设备（比如 1.8 GB 的 N1）只能单线程、不用大页运行。

**网卡**
- 服务器网卡（Intel、Mellanox 等）：DPDK 原生支持，安装脚本把它们排在前面并标为推荐。ConnectX-3（mlx4）需要设备管理的流表（`mlx4_core log_num_mgm_entry_size=-1`），还要关闭 RX scatter 和以太网流控才能达到满速，这些安装脚本都会自动处理。
- Realtek：DPDK 26.03 的 r8169 PMD 支持 RTL8125 和部分 RTL8168 型号；常见的 8111B–F、8411 不支持，只能用 AF_PACKET。
- SoC 板载网卡：很多开发板的板载网卡不是 PCI 设备，DPDK 没有驱动。Phicomm N1 的 DWMAC 用 `platforms/n1-dwmac` 里的原生 PMD 和内核 helper 接入，但这类硬件本身不适合 DPDK，只能当功能验证平台。
- 收包中断：worker 要在轻载时休眠，网卡驱动必须支持收包中断。r8169、mlx4 和 mlx5 的中断支持来自本项目的补丁。VPP 自身也有让 worker 一直轮询的地方，见 [docs/worker-idle.md](docs/worker-idle.md)。


## 实现的功能

**安装**（`deploy/install/vpp-router-install.sh`）
- 检测 CPU、内存、大页、IOMMU 和全部网卡。DPDK 原生支持的网卡优先，不支持的走 AF_PACKET，非 PCI 平台网卡按 `platforms/*/vpp-router.conf` 匹配原生 PMD。
- 下载、打补丁、编译 DPDK 和 VPP。小内存机器自动限制并行数并临时启用 zram。
- 生成 VPP 配置和 systemd 单元，不与发行版的 vpp 软件包冲突。
- 收包方式可选自适应中断：流量小时 worker 休眠，由网卡中断唤醒，CPU 可以降频；流量大时自动转为轮询。r8169、mlx4、mlx5 和 N1 平台网卡的中断支持来自本项目的补丁。
- WAN 支持 DHCP、静态地址或 PPPoE 拨号（VPP 里的 PPPoE 客户端插件，光猫改成桥接，支持 PPPoE 上的 IPv6）。PPPoE 重拨或 VPP 重启后，在请求里带上上次的 IPv4 地址和 IPv6 委派前缀作为提示，运营商接受时地址和前缀不变。
- 出口 NAT 可选 NAT44-EI（全锥形，默认）或 NAT44-ED（端口复用、端口受限锥形，运营商限制可用端口数时用），以后可在面板切换；可选 NAT 回流（hairpinning），局域网设备用 WAN 地址访问本网的端口转发。
- 支持单臂（VLAN 区分 WAN/LAN）、多网卡和 WAN trunk。VPP 只有一个 LAN 接口时网关直接配在网口上，不建网桥（小包转发约快 12%）；有多个时用网桥。
- 可选：dnsmasq 提供 LAN DHCP/DNS（已有系统 dnsmasq 时导入它的配置并替换它），IPv6-PD（可再向下游路由器委派前缀），IPsec 服务器（strongSwan + VPP），sing-box 代理入口，Gate 策略路由。
- 承载当前 SSH 的网卡交给 VPP 时，可以启用 10 分钟自动回退，没有确认就还原网卡。
- `--restore` 把网卡还给内核，`--uninstall` 删除程序但保留配置。

**管理面板**（`tools/`）

单个静态链接的 Go 程序，不依赖数据库或 Prometheus，低端 ARM 设备也能运行。各项修改同时写入配置文件和运行中的 VPP，VPP 重启后自动恢复。

| 页面 | 内容 |
|---|---|
| 总览 | 接口流量和包速率、NAT 会话（可按出口查看连接）、各线程向量率、内存和 Buffer、温度、历史曲线 |
| 接口 | 地址（静态、DHCP、SLAAC、DHCPv6）、VLAN、网桥、MTU、PPPoE 拨号和它的 IPv6、NAT 出口、NAT 回流开关，改错 60 秒内不确认就自动回滚 |
| 局域网 | DHCP 地址池和静态分配；按设备列出局域网设备（识别手机的随机 MAC）；可选按设备统计流量（含走代理和 IPv6 的），带历史曲线 |
| VPN | WireGuard 隧道和节点（可导入配置文件）的增删、启停和在线状态；IPsec |
| 路由 | Gate 的分流规则和优先级、域名表和网段表、默认出口和默认 DNS、DNS 劫持 |
| 代理 | sing-box 上游：手动设置、导入节点、订阅，测试连通 |
| 防火墙 | 端口转发（可限制来源）、开放本机端口、WAN 上的 ping、IPv6 入站防火墙、NAT 出口 |
| 系统 | 线程和 CPU 绑定、DPDK 网卡的接入和退出、收包方式和队列分配、NAT44-EI/ED 切换、NAT 超时和会话表、CPU 调速器 |
| 维护 | 服务的启停和日志、VPP 内部日志、网络测试（从 VPP 或主机 ping、traceroute、DNS 查询）、配置备份 |

**策略路由**（`tools/vpp-egress-gate`，简称 Gate）
- 按域名分流：Gate 转发 DNS 查询，应答命中规则时，先通过 VPP API 下发目的地址路由，路由生效后才把应答发给客户端；失败时返回 SERVFAIL，不会出现"解析到了但流量走错出口"。
- 按目的网段分流，出口可以是 VPP 里的隧道，也可以是 Linux 上的程序（经持久 TAP 连接，比如透明代理、sing-box）。
- 支持 Fake-IP；可选在 VPP 里拦截客户端发往公网 DNS 的查询，手动设置了 DNS 的设备也会经过 Gate。
- VPP 和 Gate 谁先启动都可以，VPP 重启后路由自动重新下发。

**后台服务**
- `vpp-router-sync`：WAN 跟随（DHCP 换址、PPPoE 重拨、出口切换时同步 WireGuard 源接口、IPsec 地址、端口转发），IPv6-PD 同步（前缀变化时重新发布、废弃旧前缀），记住委派前缀供下次请求，可选向下游路由器委派前缀（DHCPv6-PD 服务端）。
- `vpp-firewall`：按默认路由认出 WAN，端口转发和本机端口跟随主出口；NAT44-EI 下多个出口各用自己的地址池（`nat-ei-context`）；局域网目的地址阻断（VPP 输入分类表，不保存会话）。

**VPP/DPDK 补丁和插件**
- VPP 补丁：NAT44-EI 批量查找和若干修复、NAT44-ED 多出口与 hairpin 修复、不把局域网设成 inside 的 NAT 回流（ED 含分片和 ICMP 差错）、ACL 缓存、FIB 删除接口时的路径复制、WireGuard 和 IPv6 ND/RA 修复、GRO 合并的两处错误、DHCPv6-PD 前缀提示、worker 休眠与唤醒、mlx4/mlx5 收包中断、多口设备命名等，完整列表见 [patches/README.md](patches/README.md) 和 [patches/vpp/series](patches/vpp/series)。
- DPDK 补丁：r8169 多队列收包中断和组播接收；netvsc（Hyper-V）收包中断；RTL8125 非一致性 DMA PMD 和 RSS 配置。
- 树外插件：NAPT66、NAT 映射域（`nat-ei-context`）、DNS 拦截、WireGuard 与 NAT 的顺序调整、IPsec IKE 转交，strongSwan 的 VPP 后端，以及 PPPoE 客户端（取自 [vpp-pppoeclient](https://github.com/Hi-Jiajun/vpp-pppoeclient)，移植到 VPP 26.06 并修正了几处问题，见 [plugins/pppoeclient](plugins/pppoeclient/README.md)）。

## 实际运行截图

以下截图来自实际运行的管理面板，保留当时的状态、统计和历史曲线。实际 IP 地址、设备别名和部分规则名称已替换为“已隐藏”，账号操作记录已移除；输入框中的示例地址不属于实际配置。

**监控总览**：VPP 运行状态、NAT 会话、接口带宽、包速率和 Buffer 使用情况。

![管理面板监控总览](docs/screenshots/overview.png)

**接口管理**：网桥、物理口、VLAN、TAP 和隧道接口的状态与 MTU。

![管理面板接口与网桥（已脱敏）](docs/screenshots/interfaces.png)

**Gate 分流规则**：规则优先级、IPv4/IPv6、TPROXY 与 WireGuard 出口，以及已安装路由数量。

![Gate 分流规则与出口（已脱敏）](docs/screenshots/routes.png)

## 性能

完整数据和测试方法见 [docs/benchmarks.md](docs/benchmarks.md)。发包端为 TRex，接收端按序号统计丢包、重复和乱序。

**RK3588 开发板单个 A76 大核**（2.256 GHz，单 RX 队列，单臂 2.5G，64B UDP，完整生产配置：LAN 输入过滤、DNS 劫持、多出口 NAT44-EI，LAN 直接在网口上，2026-12-16），饱和转发率，单位 Mpps：

| 路径 | 转发率 |
|---|---:|
| 动态 SNAT，1 条流 | 2.08–2.09 |
| 动态 SNAT，1 万条流（每包换一条流，缓存最差情况） | 2.08 |
| WAN→LAN 静态映射（2026-11 旧配置，未重测） | 2.14 |

饱和时 worker 每次调用都满 256 包，瓶颈在 CPU。2.0 Mpps 时丢包 0.04%。1518B 大包 2.3 Gbps 零丢包。

**RK3588 开发板单个 A55 小核**（1.8 GHz，完整生产配置：LAN 输入过滤、DNS 劫持、多出口 NAT44-EI，LAN 直接在网口上，2026-12-13）：64B 动态 SNAT 饱和转发 1 万流 735 kpps、单流 757 kpps。去掉 LAN 网桥提高约 12%，RTL8125 PMD 的缓存行步长优化提高约 9%。隧道内吞吐 WireGuard 约 1 Gbps，ESP AES-128-GCM 约 2 Gbps。

同一块板子上各用一个 A55 核（1.8 GHz），和 Linux 内核的 NAT 对比（LAN→WAN 动态 SNAT，回程经同一条 NAT 会话）：

| NAT 实现 | 4 条 TCP 流，上传 / 下载 | 64B UDP，开始明显丢包时的实收 |
|---|---:|---:|
| 内核 nftables masquerade | 1053 / 1076 Mbps | 104 kpps |
| 内核 masquerade + GRO | 1444 / 1445 Mbps | — |
| 内核 masquerade + flowtable + GRO | 1582 / 1585 Mbps | 134 kpps |
| VPP NAT44-EI（完整生产配置） | 2313 / 2317 Mbps（2.5G 线速） | 750 kpps（到 700 kpps 零丢包） |

64B UDP 逐级加速，取第一个丢包超过 2% 的台阶；GRO 对 64B UDP 没有作用，内核只测了不带和带 flowtable 两种配置。内核用厂商 r8125 驱动和 6.1.57 内核，只用一个核（不用 RSS 分到多核）。TCP 是 2026-12-12 的数据，VPP 的 UDP 是 2026-12-15 重测。1.2 GHz 的数据和测试方法见 [RK3588 开发板单 A55 转发开销](docs/rk3588/rk3588-a55-forwarding-cost.md)。

**i5-9300H + ConnectX-3**（mlx4，2 worker，64B VLAN 小包，8 个源地址，NAT44-EI）：超载时 7.4–7.9 Mpps。打开 `no-multi-seg` 并关闭以太网流控之前，只有 5.2 Mpps。打开 `no-multi-seg` 后的 7.1 Mpps 与同一网卡上 testpmd 单队列纯收发的结果相同，说明这里的上限在 ConnectX-3 网卡，而不是 CPU 性能不足。

**同一台机器跑 Proxmox VE、VPP 在虚拟机里**：ConnectX-3 直通约 6.1 Mpps；经 PVE 默认的 virtio + vhost-net 虚拟网卡只有约 0.6 Mpps，超载后转发跌到接近 0，瓶颈在宿主机的 vhost-net，见 [docs/pve-virtio-nat.md](docs/pve-virtio-nat.md)。

## 安装部署

### 要求

- Debian 或 Ubuntu，x86_64 或 aarch64，root 权限，能访问网络（下载 DPDK、VPP 源码和 Go 工具链）。
- 编译每个并行进程约需 800 MB 内存（含 swap）。内存不够时脚本会减少并行数，小内存设备编译要一个小时以上。
- 至少一个交给 VPP 的网口。单网口时 WAN 和 LAN 用 VLAN 区分（WAN 默认 VLAN 100，LAN 不打标签），需要支持 VLAN 的交换机。
- 在虚拟机里运行时，转发用的网卡应当直通（整卡或 SR-IOV VF）。由宿主机软件交换的虚拟网卡（PVE/KVM 的 virtio + vhost-net，没开加速网络的 Hyper-V 合成网卡，经 vSwitch 的 vmxnet3 等）包速率上限低，超载后转发会跌到接近 0，只适合低速或测试。PVE 的 virtio + vhost-net 实测 64 字节小包约 0.6 Mpps（直通约 6.1 Mpps），见 [docs/pve-virtio-nat.md](docs/pve-virtio-nat.md)。
- 虚拟网卡也可以直接安装，VPP 一侧不用另外修改：安装器把 virtio、vmxnet3 识别为 DPDK 网卡；虚拟机没有 vIOMMU 时自动用 vfio-pci 的无 IOMMU 模式；队列数不超过虚拟网卡的上限；只有 mlx4 网卡才加 `no-multi-seg`；MTU 按网卡报告的上限设置（VPP 补丁 0050，PVE 默认的 `host_mtu=1500` 下可用）。需要在虚拟化平台上设置：
  - 允许虚拟机使用别的 MAC 收发。局域网网关是 VPP 的 `loop0`，MAC 和虚拟网卡不同。PVE 的 Linux 网桥不用改，但虚拟机网卡开了防火墙时要关掉 MAC 过滤；ESXi 的端口组要允许混杂模式、MAC 地址更改和伪传输；Hyper-V 要打开 MAC 地址欺骗。
  - 打开多队列，队列数等于 worker 数（PVE 默认 1 个队列，在网卡上设 `queues=N`），否则这块网卡只有一个 worker 收包。
  - 可选：虚拟机内存用大页（PVE 的 `hugepages` 和 `numa: 1`）；给虚拟机加 vIOMMU（PVE q35 的 `viommu=intel`），安装器就会用正常的 vfio-pci，不用无 IOMMU 模式（后者会把内核标为 tainted）。
  - Hyper-V 的合成网卡（NetVSC）在 VMBus 上，不是 PCI 设备。安装器以原生 DPDK NetVSC PMD 接入，按 UUID 绑定 `uio_hv_generic`；项目补丁支持单 RX/TX 队列的中断和自适应收包，见 [NetVSC 自适应收包](docs/hyperv-netvsc-interrupts.md)。已完成双口部署及隔离客户端的 DHCP、DNS、NAT、HTTPS 验证，见 [Hyper-V 部署记录](docs/hyperv-netvsc.md)；外部 LAN 终端和性能仍待验收。
  - 已实测 PVE virtio 和 Hyper-V NetVSC；vmxnet3 仍是按安装器的处理和平台机制推断的。
- 不需要额外的管理网口。只有运行安装脚本时（包括之后的重新配置和升级），交给 VPP 的网口会被重新绑定，经过它的 SSH 会断开，这时要从屏幕、串口调试口或一个不交给 VPP 的网口操作。首次安装只能经这个网口 SSH 时，记得启用自动回退。

### 从源码安装

```sh
git clone https://github.com/qqdwdbb/vpp-router.git && cd vpp-router
sudo deploy/install/vpp-router-install.sh  # 检测、选网卡、编译、安装、配置
```

脚本会依次询问：交给 VPP 的网卡，WAN/LAN 分配，WAN 的 DHCP、静态地址或 PPPoE 账号，收包方式（轮询或自适应中断），以及 dnsmasq、IPv6-PD、IPsec、sing-box、Gate 这些可选项。首次安装面板时，还会要求设置 `admin` 用户的密码（至少 8 位）；后续安装保留已设置的密码。面板账号与 SSH 账号独立。

### 单独构建和验证 Go 管理程序

[Reproducible Go tools](.github/workflows/go-tools.yml) 在推送代码时自动构建，也可从 GitHub Actions 手动运行。每次运行分别提供 Linux ARM64 和 AMD64 两份产物，每份都包含[八个 Go 管理程序](tools/README.md)。VPP、DPDK、插件和设备配置仍由原安装流程处理。上面的源码安装命令不变，也不依赖 Actions 产物。

在仓库根目录运行以下命令。需要 Git、Python 3.9 以上、tar、GNU Make 和安装脚本指定版本的 Go（当前为 1.25.11）。首次构建需要下载 Go 模块。

```sh
python3 build/go-tools.py arm64
python3 build/go-tools.py amd64
```

脚本从当前 Git 提交导出源码，忽略工作区和暂存区的未提交修改。它为每个架构使用两份源码目录和独立的编译缓存，复用各模块的 Makefile，关闭 CGO、工作区、自动工具链切换和 VCS 信息嵌入，固定归档顺序、时间和权限。两轮 tar 的 SHA256 一致后才写入 `out/go-tools/`。

要独立验证下载的包，先在本地检出对应 Actions 运行的提交，执行上面的构建命令。解开 Actions 下载的外层 ZIP，将下面的 `download` 指向解压目录。以 ARM64 为例：

```sh
download=/path/to/download
archive=vpp-go-tools-linux-arm64.tar
cmp "out/go-tools/$archive" "$download/$archive"
```

`cmp` 退出码为 0 表示两个 tar 逐字节相同。包内的 `BUILDINFO` 记录提交、Go 版本和目标平台，`SHA256SUMS` 可在解包后用 `sha256sum -c SHA256SUMS` 核对。随包的 `.tar.sha256` 可检查下载完整性。两轮自动构建在同一台 runner 上进行，仍建议在独立环境复核。

### 首次使用与检查

1. 安装完成后，按脚本最后打印的实际地址打开管理面板。面板使用 HTTPS，默认端口 9480，用户名为 `admin`，密码是安装时设置的密码。默认使用自签证书，首次访问时浏览器会提示证书不受信任。启用了 Linux 管理 TAP（`vpp-host`）时面板监听它的地址，否则只监听 `127.0.0.1`，访问方法见[面板文档](tools/vpp-monitor/README.md#构建和安装)中的 SSH 端口转发示例。
2. 在“总览”确认 VPP 显示运行中、流量曲线持续更新；在“接口”确认 WAN/LAN 接口状态及地址符合安装时的配置。VPP 由 `vpp-router.service` 管理，配置位于 `/etc/vpp/`（`router.conf` 为启动参数，`router.vpp` 为启动 CLI）。可在路由器上运行以下只读命令排查服务和接口状态：

   ```sh
   systemctl status vpp-router.service vpp-monitor.service --no-pager
   sudo vppctl show interface
   sudo vppctl show ip fib
   ```

3. 将客户端接入 LAN。启用了 dnsmasq DHCP 时，重新获取租约，确认客户端获得预期的地址、网关和 DNS；手动配置时使用本次安装的实际值。网关是 VPP 的 LAN 地址，DNS 使用安装时公布的 DNS 服务地址，两者不一定相同。
4. 在客户端打开一个 HTTPS 网站，验证域名解析和实际上网，并在面板观察 WAN 流量。安装了 Gate 时，再选择一个已配置分流规则的域名检查解析和访问；代理需要先配置可用上游。服务显示运行中不能代替实际联网验证。

### 重新配置与卸载

面板新建或删除 PPPoE 接口后，后台同步器根据 VPP 实际 IPv4 默认路由同步 WireGuard 源接口和
IPsec 地址；vpp-firewall 自己跟随：默认路由经过的接口都算 WAN，规则写 `@wan` 时随主出口走，
接口重建后自动重装端口转发。它与 IPv6-PD 同步同属 `vpp-router-sync` 服务（`deploy/sync/`），
共用轮询、地址快照、VPP 重启检测和重试机制，不依赖面板调用；关闭 IPv6-PD 时仍可运行 WAN 同步。
WireGuard 需升级到支持 `source_interface` 的版本。只有旧主 WAN 的配置跟随切换，
其他出口保持原配置。固定 Gate 出口的下一跳仍需手动调整。

WAN 地址跟随覆盖 DHCP 换址和 PPPoE 重拨；IPsec 地址同步在关闭 IPv6-PD 时仍运行。
PD 同步服务停止时保留 `/run` 中的前缀记录，以便切换后继续废弃旧前缀，整机重启仍会清空。
切换会中断现有连接，客户端需要重连。光猫拨号且给 VPP 分配私网 IPv4 时，外网 VPN 和
端口转发仍需在光猫上配置转发；LAN 公网 IPv6 仍要求上游提供 DHCPv6-PD。

`tests/integration/integration_wan_switch.py` 在独立网络命名空间运行真实 PPPoE 服务端、
DHCP 服务端、VPP 和 WireGuard 客户端，验证双向切换、DHCP 换址、NAT、端口转发及
IPsec 命名空间的地址同步和 UDP 500/4500 回包。该测试的 IKE 端口使用 UDP 应答器，
不验证 IPsec 认证或 ESP 数据面；不改动测试机的物理接口和已安装服务。加 `--ipv6` 运行 PPPoE 上的 IPv6-PD 场景：
LAN SLAAC 与转发、服务端断线重拨后重绑 DHCPv6-PD、前缀更换后旧前缀在客户端被废弃。

以下命令按需单独执行。在仓库目录中重新配置网卡和地址（不编译，会重新生成接口配置）：

```sh
sudo deploy/install/vpp-router-install.sh --config-only
```

停止 VPP 并把网卡交还内核驱动：

```sh
sudo deploy/install/vpp-router-install.sh --restore
```

卸载程序和服务，保留 `/etc/vpp/`：

```sh
sudo deploy/install/vpp-router-install.sh --uninstall
```

### 自定义端口与详细文档

面板（9480）、Gate 的 DNS（1053）和 sing-box 的 SOCKS5、TPROXY、Fake-IP DNS（1080、2082、5354）的端口都可以自定义：安装时按提示修改，或者用环境变量指定，比如：

```sh
sudo VPP_PANEL_PORT=8443 VPP_SOCKS_PORT=7890 deploy/install/vpp-router-install.sh
```

所有选项和行为见 [deploy/install/README.md](deploy/install/README.md)，构建参数见 [docs/rebuild.md](docs/rebuild.md)，Gate 的配置见 [tools/vpp-egress-gate/README.md](tools/vpp-egress-gate/README.md)。

### 部署模块

`deploy/` 下的防火墙、IPv6、IPsec、DNS 分流、代理等模块，是从一台单臂设备的实际部署整理出来的。它们用中性名称（`nic0`、`nic1`、`mgmt0`、`vrouter`）和合成地址编写，部署前用私有 profile 渲染成设备上的实际值：

```sh
cp deploy/profiles/example.profile.json ~/mydevice.profile.json   # 编辑，不要放进仓库
python3 deploy/install/stage-source.py /tmp/source --profile ~/mydevice.profile.json
```

详见 [docs/deployment.md](docs/deployment.md)。新装机器用上面的安装脚本即可，不需要这一步。其中不少模块是迁移时的记录，已被安装器和面板后端取代，这些 README 的开头注明了现在的做法。

## 运行过的硬件

| 设备 | 架构 | 内核 | 说明 |
|---|---|---|---|
| RK3588 开发板（RK3588S） | aarch64 | Rockchip vendor 6.1 | RTL8125B 需要 `platforms/rtl8125-noncoherent` |
| RK3568 开发板 | aarch64 | 6.18 | RTL8125B 需要 `platforms/rtl8125-noncoherent`；网卡用 `uio_pci_generic`，vfio-pci 打开设备时的复位会让 PCIe PHY 掉电 |
| Phicomm N1（Amlogic S905D） | aarch64 | 6.18 | 板载网卡需要 `platforms/n1-dwmac` |
| x86_64 主机 | x86_64 | 7.0 | Ubuntu 26.04；ConnectX-4 Lx（mlx5）测过收包中断 |
| i5-9300H 主机 | x86_64 | — | ConnectX-3（mlx4） |

其他网卡和平台能否用 DPDK 原生驱动，安装脚本会在安装时判断，不支持的走 AF_PACKET。代理和 Fake-IP 部分没有内置域名和服务规则，需要自己提供。补丁和部署流程只验证到文档写明的程度，生产使用前请自行测试。

## 目录

| 目录 | 内容 |
|---|---|
| `patches/vpp`、`patches/dpdk` | 对原版 VPP、DPDK 的补丁系列 |
| `plugins` | 树外 VPP 插件和 strongSwan 的 VPP 后端 |
| `platforms` | 硬件相关内容：RTL8125 非一致性 DMA PMD、RK3588 DDR 设置、Phicomm N1 网卡 |
| `deploy/install` | 从源码安装（`vpp-router-install.sh`）和迁移安装（`install.py`） |
| `deploy/*` | 防火墙、IPv6、IPsec、LAN 服务、DNS 分流、代理等部署模块 |
| `tools` | 管理面板、Gate 和各项服务，见 [tools/README.md](tools/README.md) |
| `tests/unit` | 普通 Linux 机器上可运行的测试 |
| `tests/integration` | 需要 root、VPP 或真实设备的测试 |
| `benchmarks` | TRex 压测和性能分析脚本；`benchmarks/history` 是单次实验的脚本 |
| `docs` | 部署、重建、性能和设计文档；`docs/rk3588` 是 RK3588 开发板的专项记录 |
| `build/history`、`docs/history` | 开发过程中的构建脚本和记录，依赖当时的设备，仅供参考 |

## 测试

在 Linux 上运行：

```sh
python3 -m pytest tests/unit
(cd tools/vpp-monitor && go test ./...)   # 每个 Go 模块各自运行
```

`test_vrouter_linux_sequence_capture` 需要 C 编译器和 Linux 头文件。需要 root、VPP 或真实环境的 Go 测试会自动跳过。`tests/integration` 和 `benchmarks` 里的脚本可能改动网络配置，运行前先读脚本并查看 `--help`。

两份 `test_vrouter_*_small_packet_perf.py` 是需要真实设备的独立压测脚本，从环境传入 `CLIENT_IP`、`ROUTER_IP`、`CLIENT_USER`、`ROUTER_USER` 和 `GATEWAY_MAC`。可用 `CLIENT_INTERFACE` 指定发包接口，VPP 压测还可用 `VPP_WAN_INTERFACE` 指定 WAN 计数器接口。

## 许可证

本仓库使用 [Apache-2.0](LICENSE)，以下内容例外：

| 内容 | 许可证 |
|---|---|
| `platforms/rtl8125-noncoherent` 的 DPDK r8169 补丁 | 随原文件，BSD-3-Clause |
| `tools/vpp-monitor/web/uPlot.*` | MIT，见 `uPlot.LICENSE` |
| `plugins/pppoeclient/pppox/pppd/` 下从 pppd 移植的文件 | 随原文件，BSD 类许可，见 `plugins/pppoeclient/THIRD_PARTY_LICENSES.md`；分发时带上该目录的 `LICENSE`、`NOTICE` |

`plugins/strongswan-vpp` 修改的是 VPP 自带的 `vpp_sswan`（Apache-2.0）。构建出的插件由 strongSwan（GPL-2.0-or-later）加载运行，分发编译产物时要同时遵守 strongSwan 的许可证。

## 致谢

本项目建立在这些开源项目之上：

- [VPP](https://fd.io)（FD.io）：转发平面
- [DPDK](https://www.dpdk.org)：用户态网卡驱动
- [GoVPP](https://github.com/FDio/govpp)：面板和 Gate 调用 VPP API
- [sing-box](https://github.com/SagerNet/sing-box)：代理入口和上游
- [strongSwan](https://www.strongswan.org)：IPsec 服务器
- [dnsmasq](https://thekelleys.org.uk/dnsmasq/doc.html)：LAN DHCP/DNS
- [WireGuard](https://www.wireguard.com)：VPN 协议
- [uPlot](https://github.com/leeoniya/uPlot)：面板的图表
- [TRex](https://trex-tgn.cisco.com)：性能测试发包
- [vpp-pppoeclient](https://github.com/Hi-Jiajun/vpp-pppoeclient)（Jiajun Liang，[@Hi-Jiajun](https://github.com/Hi-Jiajun)）：PPPoE 客户端插件，`plugins/pppoeclient` 取自这里；它最初移植自 RaydoNetworks 的 vpp-pppoeclient，PPP 协议部分来自 [pppd](https://github.com/ppp-project/ppp)（Paul Mackerras 等）

开发过程中得到了 [Codex](https://openai.com/codex) 和 [Claude Code](https://claude.com/claude-code) 的强力支持。
