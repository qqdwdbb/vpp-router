# 从源码安装：vpp-router-install.sh

`vpp-router-install.sh` 在一台新机器上从头装一台基本路由：

```sh
sudo deploy/install/vpp-router-install.sh                # 检测、选网卡、编译、安装、配置
sudo deploy/install/vpp-router-install.sh --config-only  # 不编译，重新选网卡和地址
sudo deploy/install/vpp-router-install.sh --restore      # 停止 VPP，网卡还给原内核驱动
sudo deploy/install/vpp-router-install.sh --uninstall    # 还原网卡，删除程序和服务，保留 /etc/vpp
```

- 检测架构（x86_64、aarch64）、CPU、内存、大页、IOMMU 和全部物理网卡。DPDK 原生支持的网卡排在前面并标为推荐；装好后按 DPDK 构建产物的 PCI ID 表精确判断。DPDK 不支持的网卡用 AF_PACKET 接入。
- RTL8111/8168（10ec:8168）按芯片版本判断：读 BAR2 的 TxConfig，读不到时用内核日志里的 XID。DPDK 26.03 的 r8169 只支持 8168G/GU/EP/H/FP/M/KB，8111B–F（含常见的 8111E/F）和 8411/8411B 会改用 AF_PACKET。
- mlx4（ConnectX-3）的 PMD 在端口启动时用 ibverbs 装收包流规则，要求 `mlx4_core` 以 `log_num_mgm_entry_size=-1`（设备管理的流表）加载；默认的 -10 下规则被拒（`cannot attach flow rules (code 95, "Operation not supported")`），端口启动失败。选了 mlx4 网卡且参数不是 -1 时，脚本写入 `/etc/modprobe.d/vpp-router-mlx4.conf`（mlx4_core 在 initramfs 中时同时重建 initramfs），并询问是否在安装时重新加载 mlx4 驱动（会短暂断开本机所有 mlx4 网口）。当前 SSH 经过 mlx4 网口、拒绝重新加载或驱动卸载不掉时，不启动 VPP，设为开机启动并提示重启。其他 modprobe 配置把该参数设成别的值，或 mlx4_core 编进了内核时，停止安装并说明。`vpp-router-ctl prep` 每次启动前加载 `mlx4_ib`/`mlx5_ib` 和 `ib_uverbs`，并检查该参数，不是 -1 时直接报错，不再让 VPP 端口启动失败。卸载时删除这个 modprobe 文件。
- 选了 mlx4 网卡时 DPDK 配置加 `no-multi-seg`：RX scatter 打开时每个接收描述符带多个分段，网卡本身收不过来（`ethtool -S` 的 `rx_fifo_errors` 增长、发出 PAUSE）。ConnectX-3（i5-9300H，2 worker／2 队列，64 字节 VLAN 小包，8 个源地址，NAT44-EI）实测上限从 5.2 Mpps 升到 7.1 Mpps，与 testpmd 单队列纯收发相同。路由器各接口 MTU 都是 1500，用不到多段 buffer。
- mlx4/mlx5 网卡保留内核网卡，`vpp-router-ctl prep` 用 `ethtool -A` 关闭其以太网流控（PAUSE），原设置记在 `/run/vpp-router/pause-<网卡>`，`release` 时恢复。流控开着时，网卡收不过来就让交换机暂停发送，超载时吞吐反而跌到 4.6 Mpps；关闭后超载时保持在 7.4–7.9 Mpps。同一台机器上 4 个 RX 队列分给 2 个 worker 反而降到 5.7 Mpps（在途 buffer 超出 8 MB L3），所以队列数仍跟 worker 数一致。
- 非 PCI 网卡按 `platforms/*/vpp-router.conf` 匹配原生 PMD。目前有 Phicomm N1（`platforms/n1-dwmac`）：PMD 编进 DPDK，`n1_dma.ko` 针对当前内核编译，VPP 单线程、不用大页。其他开发板的平台网卡用 AF_PACKET。
- 选了 PCI、AF_PACKET 或支持中断的平台网卡（包括 N1）时询问收包方式，默认轮询：每个 VPP 线程占满一个 CPU，一直全速运行。选择中断时使用 VPP 的 adaptive 模式：流量小时线程可休眠、由网卡中断唤醒，流量大时自动转为轮询；实际休眠还取决于其他 VPP 节点。PCI 收包中断一般需要 MSI-X，因此会把 `uio_pci_generic` 换成 `vfio-pci`（所选网卡不在 IOMMU 组里时用 no-IOMMU 模式，只看整机有没有 IOMMU 不够：RK3568 的 IOMMU 不管 PCIe）。r8169 网卡例外：补丁只用一个中断向量，INTx 就够，保持 `uio_pci_generic`（RK3588 开发板一直这样运行）；DMA 非一致性平台也优先用它。原因是 vfio-pci 打开 RTL8125 时做总线复位，在 RK3568 上会让两个网口共用的 PCIe3 PHY 掉电、整机卡死；vfio-pci 还会让空闲设备进 D3cold 回不来，所以控制脚本加载它时总是带 `disable_idle_d3=1`。内核没有所选的驱动时（例如一块 RK3568 开发板的 ophub 内核既没有 vfio-pci 也没有 uio_pci_generic），编译前就提示，可以改用 AF_PACKET，或者按本机内核头文件另外编译这两个模块后重新运行。同时在 VPP 启动配置中写入 `session { use-private-rx-mqs }`，让 Host Stack 消息队列也能自适应进入中断等待。`vpp-router-ctl post` 在 VPP 启动后逐个设置 `rx-mode adaptive`，再从 `show interface rx-placement` 核对，PMD 不支持的网卡保持轮询并写入日志。RTL8125 等 r8169 网卡的收包中断来自 `patches/dpdk` 的补丁，支持最多 4 个 RX 队列，已在 RK3588 开发板 RTL8125 上完成四队列逐队列中断与轻载测试，其他型号及高负载尚未验证。N1 的中断验证范围见其平台 README。mlx4（ConnectX-3）的收包中断来自 VPP 0030，已在 ConnectX-3 主机（i5-9300H）上验证空闲休眠、低速唤醒不丢包和满载吞吐；mlx5 尚未打开。
- 面板“系统 → CPU 频率”可保存最低频率保护，在保留动态 governor 和原最高频率的前提下，为升频期间留出处理能力。下限影响整个调频组，须按实际峰值和转发路径压测；控制脚本在 VPP 启动前恢复设置。取消保护会恢复首次启用前的下限，详见 [动态调频突发实测](../../docs/rk3588/rk3588-adaptive-switch-timing.md#动态调频与冷启动突发2026-11-27)。
- 有 worker 时，worker 的 CPU（2 起）只留给 VPP：写入 `/etc/systemd/system.conf.d/90-vpp-router-cpu.conf`，systemd 之后启动的服务和登录会话默认用其余的 CPU（含 CPU 0 和主线程的 CPU），`vpp-router.service` 自己用全部 CPU；`vpp-router-ctl post` 在 VPP 启动后把已经在运行、允许用全部 CPU 或上次系统 CPU 范围的用户态进程挪走（其他自定义亲和性不动），再把 DPDK 的中断线程 `dpdk-intr` 设成 SCHED_FIFO 10（不论安装时选的收包方式，面板可以在运行时改成中断）。否则 worker 在中断态睡下后其他进程会占用它的 CPU，包到了要等调度器把它们换下去：RK3588 开发板上空闲时每几千个 ping 就有一次 10–18 ms，隔离后 24000 个 ping 最长 0.76 ms（[实测](../../docs/rk3588/rk3588-adaptive-switch-timing.md)）。没有 worker 时不限制。卸载时删除这个文件；已经在运行的进程要重启后才回到全部 CPU。
- 编译并行数按每进程 800 MB（内存加 swap）计算。内存不够用满全部 CPU 时，编译期间临时启用与内存同样大小的 zram swap，编完或脚本退出时撤除；用 `--jobs N` 指定并行数时不启用。Phicomm N1（1.8 GB 内存）因此用 4 个进程编译，完整安装约 67 分钟。
- 内存小于 3 GB 时只编译所选网卡需要的 PMD。aarch64 只编通用版本，不编 VPP 针对服务器 CPU 的变体（`neoversev2` 等，变体列表从源码的 `cpu.cmake` 读取）。
- 只安装运行需要的 CMake 组件（`vpp`、`vpp-plugin-core`、`vpp-plugin-dpdk`、`vpp-crypto-engines`、`libvppinfra`），不需要 pip；纯 Python 的 `vpp_papi` 从源码复制到系统 Python 的本地包目录（Debian/Ubuntu 上是 `/usr/local/lib/python3.X/dist-packages/`），可以直接 `import vpp_papi`。VPP 自带的 `etc` 模板、`elog_dump` 和 VAT 测试插件不安装。
- 编译并启用的插件：dpdk（有 PCI 或平台网卡时启用）、af_packet、tap、nat44_ei 或 nat（NAT44-ED，两个都编译，只启用所选模式的那个）、wireguard、acl、abf、dhcp、mss_clamp、ping、vxlan、gre、nat_ei_context、dns_intercept，选 IPsec 时加 ipsec_ike_punt。dns_intercept 总是启用，供 Gate 将客户端发往公网 DNS 的查询送到 Linux（没有它的旧安装用 acl、abf 完成同样的事，每个包多一次 ACL 匹配），之后再装 Gate 也可使用；插件加载本身不会启用 DNS 接管。af_packet、vxlan、gre 总是启用，面板接口页可以新建 AF_PACKET、VXLAN、GRE 接口；以前的安装重新运行时会因此重新编译 VPP。
- 多网卡：选一个 WAN，其余 LAN 桥接到桥域 1，网关为 BVI `loop0`。
- LAN 直接在网口上：VPP 只剩一个 LAN 接口（一个 LAN 网卡、单网卡的 LAN VLAN，或 WAN trunk 上的 LAN VLAN），并且 Linux 不用 TAP 接入时，不建网桥，网关地址、IPv6 RA、NAT 回流直接配在这个接口上，每个包少走 `l2-input`、`l2-learn`、`l2-fwd` 三个节点（RK3588 开发板单 A55 小包 NAT 转发约快 12%，见 `docs/rk3588/rk3588-a55-forwarding-cost.md`）。Linux 接入 LAN 时选“Linux 自己的网卡”：一块没交给 VPP 的网卡，和 VPP 的 LAN 口接在同一个交换机（同一 VLAN）上。`vpp-router-ctl post` 每次 VPP 启动后照样用 ip 命令给它设地址和默认路由，VPP 停止时保留（本机仍在 LAN 上，dnsmasq 的 DHCP、DNS 和从它登录的 SSH 不断，所以重新配置时不拒绝从它登录），`--restore` 时删除；它的 TX 校验和照常由硬件算。这块网卡不能再由 DHCP 客户端、NetworkManager 或 ifupdown 管理。`router.env` 记 `HOST_LINK`（`tap` 或 `nic`）、`HOST_TAP`（Linux 侧接口名）和 `LAN_IF`（VPP 的网关接口）。从网桥改成直接配在接口上时，网关沿用原来 `loop0` 的 IPv6 链路本地地址（`set interface ip address <接口> fe80::…/128`，VPP 没有单独设链路本地地址的命令），客户端记住的 IPv6 默认路由不变；Gate 配置里的 `lan_interfaces`、`hijack_vpp` 的接口、`hijack_interfaces`，`vpp-router-sync` 的 `lan_interface` 和下级 DHCPv6-PD 服务的接口，以及防火墙 `lan_deny` 的接口跟着改名。网关不在网桥上时 LAN 口不开混杂模式。LAN 网卡多于一个，或 Linux 用 TAP 时，仍用网桥。
- 多网卡也可显式选择 WAN trunk：WAN VLAN 与该口上的 LAN VLAN 分离，其他 LAN 口加入同一 LAN 桥。物理口仍按 `wan0`、`lan0` 等命名，子接口为 `wan0.<VLAN>`；默认仍是独立 WAN。
- 自定义业务配置独立保存：`router.vpp` 中追加的 `exec` 行在重配时保留；`dnsmasq.conf` 里自己加的行也保留。安装器不默认安装任何站点的 VLAN、分流名单或 Linux 服务策略。
- 可用 `VPP_EXTRA_PLUGINS=dslite,nat66,wg_nat_order` 显式追加插件（`nat_ei_context`、`dns_intercept` 现在总是安装，写在这里也只装一次）。项目插件从对应连字符目录复制并一起编译，附加插件同时写入启动配置；默认安装集合不变。VPP 26.06 的 NAT CMake 会在首个未选组件处返回，因此选择 nat66 时也须包含其前面的 dslite。
- 单网卡：WAN 和 LAN 用 VLAN 区分，WAN 默认 100，LAN 默认 1（不打标签）。
- WAN 用 DHCP、静态地址或 PPPoE 拨号，出口做 NAT44（output-feature），安装时选 EI（默认，全锥形）或 ED（端口复用、端口受限锥形，运营商限制可用端口数时用），重新运行时默认沿用启动文件加载的插件，以后可以在面板系统页切换。重新运行时换了模式，`router.vpp` 按新模式重新生成，它保留的 `exec` 行所执行的文件（比如多出口用的 `router-local.vpp`）由 `vpp-system nat-mode` 按系统页切换的同一套规则改写，改写前的文件存在 `/var/lib/vpp-router/nat-mode/`；改不了（规则见 `tools/vpp-system` 的 README），或者没有带这个子命令的 vpp-system（没装面板）而这些文件里有 NAT44 命令时，保持原来的模式并说明原因。TCP 会话空闲回收时间和 RK3588 开发板一样：已建立 1800 秒、握手和关闭中 120 秒（VPP 默认是 7440 秒和 240 秒），UDP 300 秒、ICMP 60 秒保持默认。可选 `vpp-host` TAP 给 Linux 管理用，并可在其上运行 dnsmasq 提供 LAN DHCP/DNS。
- NAT 回流（hairpinning）可选，默认关：开启时 `router.vpp` 加 `set interface nat44 [ei] hairpinning <LAN 网关接口>`，局域网里的设备用 WAN 地址访问本网的端口转发时转回局域网（服务端看到的来源是 WAN 地址）。只有能被 NAT 映射回内网的 TCP/UDP 包才进 NAT（补丁 0043/0044），但 loop0 收到的每个 IPv4 包都多一次重组查表和目的地址检查（约 75 时钟周期），满负荷时 NAT 吞吐约降低 8%，测量见 `docs/nat44-offload-hairpin.md`。重新运行时默认沿用 `router.vpp` 里的设置；`--config-only` 而已装的 NAT 插件没有这条命令时不提供。以后可以在面板接口页的网桥表开关。
- LAN 只运行一个 dnsmasq：`vpp-host` 上的 `vpp-router-dnsmasq.service`，配置在 `/etc/vpp/dnsmasq.conf`，静态分配在 `/etc/vpp/dhcp-hosts`（`dhcp-hostsfile`，改完 `systemctl reload vpp-router-dnsmasq` 生效，不中断 DHCP 和 DNS），租约在 `/var/lib/vpp-router/dnsmasq.leases`。`dnsmasq.conf` 不再整个重新生成：安装脚本和面板只就地修改它管理的几行（`interface`、`bind-interfaces`、`except-interface`、`listen-address`、`dhcp-authoritative`、IPv4 的 `dhcp-range`、不带标签的 `router` 和 `dns-server` 选项、`dhcp-leasefile`、`dhcp-hostsfile`），其余行原样保留，自定义配置直接写在这个文件里。重新运行时地址池和租期以文件里的为默认值。装了面板时，`dhcp-script` 设为 `vpp-interfaces`（dnsmasq 支持时同时加 `script-on-renewal`），面板“局域网”页用它记录的客户端识别设备，地址池和静态分配也在那里修改，见 `tools/vpp-interfaces/README.md`。
- Linux 的默认路由改走 VPP 时，原来网卡上 DHCP 得到的 DNS 随网卡交给 VPP 一起没了。`vpp-router-ctl post`（每次 VPP 启动）用 `resolvectl` 给 `vpp-host` 设 DNS：dnsmasq 接到了 Gate（有 `/etc/vpp/dnsmasq-gate.conf`）时指向 dnsmasq；否则指向安装时填的地址（不装 Gate 时询问，默认 1.1.1.1 和 119.29.29.29，存在 `router.env` 的 `HOST_DNS_PUBLIC`，重新运行时以它为默认值），因为没有 Gate 的 dnsmasq 读 `/etc/resolv.conf`，也就是 systemd-resolved，两边互问会成环；dnsmasq 经 resolved 也用这些地址。第一次安装时 Gate 在 VPP 启动后才装好，装完再执行一次 `vpp-router-ctl host-dns`。只在 systemd-resolved 运行时设置。
- 系统 dnsmasq（`dnsmasq.service` 已启用或正在运行）会和它争用 53、67 端口，不能同时运行。安装脚本用 `dnsmasq-lan.py` 从运行中的进程找出它实际读取的配置（`-C`、`-7`、`conf-file`、`conf-dir`，也可以用 `DNSMASQ_CONF`、`DNSMASQ_CONF_DIR` 指定），列出能导入和不导入的内容，同意后导入，然后停用并屏蔽系统 dnsmasq：`dhcp-host` 和 `dhcp-hostsfile` 里 LAN 网段内的静态分配进 `dhcp-hosts`；LAN 网段内的 IPv4 地址池作为默认值；监听、端口、租约文件、RA、服务相关的选项以及网关和 DNS 选项由 VPP 的拓扑决定，不导入；其余配置追加到 `dnsmasq.conf`，未通过 `dnsmasq --test` 时改成注释；LAN 网段内的现有租约复制过来，设备续租时拿到原来的地址。不同意时保留系统 dnsmasq，LAN 上不运行 dnsmasq。系统 dnsmasq 原来的状态记在 `/var/lib/vpp-router/system-dnsmasq`，`--restore`、`--uninstall` 和自动回退时恢复。2026-11 以前按系统 dnsmasq 方式安装的机器，重新运行时先还原当时对系统配置的修改，再按上面的方式导入。
- 不写 `/etc/vpp/startup.conf`：它属于发行版的 vpp 软件包（deb conffile、rpm `%config`），包升级会提示换成包里的版本，`apt purge` 会删除，rpm 卸载会改名为 `.rpmsave`。VPP 启动参数写在 `/etc/vpp/router.conf`。以前版本生成的 `startup.conf` 在重新安装或 `--config-only` 时移到 `/var/lib/vpp-router/startup.conf.bak`，当时另存的原文件（`startup.conf.orig`）放回原处。
- 检测到发行版的 `vpp.service`（已安装且未屏蔽）时询问是否停止并 `mask`：它开机时会占用 `/run/vpp/cli.sock`，dpdk 插件还会接管所有绑定到 vfio-pci 的网卡。拒绝时，若它已启用或正在运行则停止安装。编译完成后才停止它；屏蔽前的状态记在 `/var/lib/vpp-router/distro-vpp-masked`，`--uninstall` 解除屏蔽，原来开机启动的重新启用，但不立即启动。
- 承载当前 SSH 的网卡交给 VPP 时，可启用 10 分钟自动回退：到时没有执行 `vpp-router-ctl confirm` 就停止 VPP 并还原网卡，不会重新启动 VPP。
- 同时编译本仓库的 VPP 插件 `ipsec_ike_punt`（`plugins/ipsec-ike-punt`），供下面的 IPsec 服务器选项使用；不选该项时插件只装进 `vpp_plugins/`，`router.conf` 不启用它。插件一旦加载，就会接管发给 VPP 的 ICMPv6 Packet Too Big，并在 IPsec 加密前插入 PMTU 检查。
- 询问是否用作 IPsec 服务器（默认否，以前选过则默认是）。这一项只配置 VPP 一侧，strongSwan 及其 `kernel-vpp` 后端要另外安装（参考 `plugins/strongswan-vpp/` 和 `tools/ipsec/`）：
  - `router.conf` 启用 `ipsec_ike_punt`；`vpp-router-ctl prep` 在 VPP 启动前建网络命名空间 `vpp-ipsec`。
  - `router.vpp` 建 `tap2082`，Linux 一端在 `vpp-ipsec` 里，名字与 VPP 的 WAN 接口相同（`kernel-vpp` 按 Linux 接口名找 VPP 接口，所以 WAN 名超过 15 个字符时不能启用），两端地址 `10.63.40.1/30`↔`.2`、`fd42:1111:2222:40::1/64`↔`::2`。
  - WAN 上 UDP 500 和 UDP 4500 中以 4 个 0 开头的 IKE 报文转进命名空间，ESP 留在 VPP 加解密；这两个端口在 NAT44 中做身份映射；解密后的流量以 `tap2082` 为接收接口进入 VPP（`ipsec cleartext ingress`），再走路由和出口 NAT。
  - `vpp-router-ctl post` 把 VPP 的 WAN IPv4 地址（/32）和一个全局 IPv6 地址（/128）配到命名空间里的同名接口上，默认路由经 `tap2082` 回到 VPP。WAN 用 DHCP 且地址后来变了，执行 `vpp-router-ctl ipsec` 重新设置。
  - charon 在命名空间里运行（`ip netns exec vpp-ipsec ipsec start`），绑定上面的 WAN 地址；需要 DNS 时写 `/etc/netns/vpp-ipsec/resolv.conf`。VPN 地址池不要和 LAN 重叠，回程按默认路由经 WAN 出去，才会被加密。
- 同时编译并安装管理面板 `vpp-monitor` 和它转发的 `vpp-interfaces`（接口）、`vpp-wireguard`（WireGuard）、`vpp-firewall`（防火墙）、`vpp-system`（线程、收包方式、NAT 参数、CPU 调速器），各自一个同名服务，详见它们在 `tools/` 下的 README。Go 工具链（1.25.11）按校验和从 go.dev 下载到构建目录，不装进系统；下载不了时用 `GO_URL` 换镜像，Go 模块用 `GOPROXY` 换代理。面板只监听 `vpp-host` 的地址（局域网打开 `https://<vpp-host 地址>:9480/`，端口可改，见下文），没有 `vpp-host` 时只监听 `127.0.0.1`。第一次安装时输入面板用户 `admin` 的密码，以后保留。
- 可选安装 Gate（默认不装，路由页面用它）：VPP 启动后运行 `tools/vpp-egress-gate/install.py`，回答它的问题，再装上 `gate-admin`。Gate 安装器会校验并激活 dnsmasq 缓存到 Gate 的转发、缓存参数和服务依赖；失败时恢复 DNS 配置和服务状态，不再单独询问是否启动 Gate。已经装了 Gate 的机器重新安装时自动装上 `gate-admin`。重新生成 `router.vpp` 时保留其他程序追加的 `exec` 行（例如 Gate 的设备配置）；面板对接口的修改不保留，`--config-only` 按这次的回答重新生成。
- 默认安装 sing-box 作为局域网的代理入口（可以不装，版本 1.14.3，和 RK3588 开发板相同，按校验和从 GitHub 下载，`SINGBOX_URL` 可换镜像），和 RK3588 开发板一样提供：局域网 SOCKS5 `vpp-host 地址:1080`（不认证），以及给 Gate 代理规则用的 TPROXY（2082）和 Fake-IP DNS（127.0.0.1:5354），端口都可以改。真实地址和 Fake-IP 地址进同一个 TPROXY 入站：规则的 DNS 用 Fake-IP DNS 时域名解析成地址池里的地址，用其他 DNS 时解析成真实 IP，网段总是真实 IP。TPROXY 的端口和地址池与 Gate 一致：Gate 已装时从它的配置读取，新装 Gate 时把同样的值传给它的安装程序。代理程序收到的是 Fake-IP 地址，要用自己发出的映射查回域名再交给上游，所以只转发目的 IP 的程序（比如 ipt2socks）不能替代它。Fake-IP DNS 只伪造 A 和 AAAA，HTTPS、SVCB、ANY 回空答案，其他类型（MX、SRV、TXT 等）经代理用 TCP 问 8.8.8.8（`singbox-config.py entry --remote-dns` 可改），不能交给系统解析器：路由器上那是 dnsmasq，它问 Gate，Gate 的 Fake-IP 规则又把查询送回 sing-box，绕到超时。
- 不装 sing-box 又安装 Gate 时，脚本问本机是否另有代理客户端（比如 mihomo、xray）提供 TPROXY 入站和 Fake-IP DNS。有就由 Gate 的安装程序询问它的端口；没有（默认）就给 Gate 加 `--no-proxy`，不生成代理规则，免得规则里的域名解析失败。只有 SOCKS5 这类代理服务器时要装 sing-box、上游选 SOCKS5（用户名可以不填）：代理服务器不能直接接收 TPROXY 流量。以后要代理，重新运行脚本装 sing-box，再在面板的路由页面添加 TPROXY 出口。
  - 配置在 `/etc/vpp/sing-box/`（只有 root 可读），sing-box 用 `-C` 合并加载：`entry.json` 是入口，每次运行本脚本都重新生成；`upstream.json` 是上游，只在第一次写，之后归你管理，本脚本不再改动。
  - 上游是 `upstream.json` 里标签为 `proxy` 的出站或 endpoint，sing-box 支持的任何协议都行（SOCKS5、Trojan、Shadowsocks、VLESS、WireGuard 等）。安装时可以按提示填 SOCKS5 或 Trojan，或者导入一个 sing-box 出站或 endpoint 的 JSON 文件（一个对象、它们的列表，或带 `outbounds`/`endpoints` 的片段；只有一个时自动设成 `proxy`，WireGuard 自动放进 `endpoints`），也可以稍后配置。还没有上游时，占位配置拒绝所有代理流量，不会不经代理就连出去。
  - 换上游：在面板的“代理”页面用向导设置，或从 sing-box 配置、分享链接、订阅导入（由一起安装的 `vpp-proxy` 执行，见 `tools/vpp-proxy/README.md`）；也可以直接编辑 `upstream.json` 再 `systemctl restart vpp-router-sing-box`，启动前会先用 `sing-box check` 检查。服务是 `vpp-router-sing-box.service` 和 `vpp-proxy.service`。UDP 要上游协议支持（SOCKS5 要支持 UDP ASSOCIATE）。
- 端口可以自定义：面板（默认 9480）、Gate 的 DNS（1053）、sing-box 的 SOCKS5（1080）、TPROXY（2082）和 Fake-IP DNS（5354）。回答完 sing-box 的问题后，脚本列出这次会用到的端口并询问是否修改；也可以用环境变量 `VPP_PANEL_PORT`、`VPP_GATE_DNS_PORT`、`VPP_SOCKS_PORT`、`VPP_TPROXY_PORT`、`VPP_FAKEDNS_PORT` 指定。端口要在 1 到 65535 之间、互不相同，不能是 53 和 67（客户端的 DNS 和 DHCP 用的是这两个固定端口，Gate 通过重定向接收 53 端口的查询）。选定的值记在 `/var/lib/vpp-router/ports`，重新运行和 `--config-only` 时沿用。Gate 的 DNS、TPROXY 和 Fake-IP DNS 只在第一次生成 Gate 配置时使用，之后以 `/etc/vpp/egress-gate.json` 为准，要改时改那里（或在面板的路由页面改代理规则）。
- 升级或 `--config-only` 会在覆盖旧配置和程序前，使用旧控制脚本停止 VPP、释放原网卡；释放失败则停止操作。当前 SSH 的本地地址或回程接口属于旧 VPP 的网络时，拒绝停服，须改用屏幕、串口或不经过 VPP 的网口执行：Linux 网卡回退不能恢复原来经 VPP TAP 的连接。

| 内容 | 位置 |
| --- | --- |
| 程序 | `/usr/local/bin/vpp`、`/usr/local/bin/vppctl`（在 PATH 里，`sudo vppctl` 直接可用），面板和管理服务 `/usr/local/bin/{vpp-monitor,vpp-interfaces,vpp-wireguard,vpp-firewall,vpp-system,gate-admin}`，可选的 `/usr/local/bin/sing-box` 和 `vpp-proxy`（配置在 `/etc/vpp/sing-box/`、`/etc/vpp/proxy/`），控制脚本 `/usr/local/sbin/vpp-router-ctl`，辅助脚本 `/usr/local/libexec/vpp-router/` |
| 库和插件 | `/usr/local/lib/vpp-router/`（私有库、`vpp_plugins/`、`vpp_crypto_engines/`），RPATH 指向这里，不改 `ld.so.conf` |
| 数据 | `/usr/local/share/vpp/api/`（API 定义），`/usr/local/share/vpp-router/`（DPDK PCI ID 表、仓库版本） |
| 平台内核模块 | `/lib/modules/<内核版本>/updates/vpp-router/`；没有设备匹配表，不会被自动加载，只由 `vpp-router-ctl` 加载 |
| 安装清单 | `/var/lib/vpp-router/installed-files`：装到系统目录的每个文件。升级时删除新版本没有的旧文件，`--uninstall` 按它删除；已存在且不在清单里的文件（例如手工部署的 VPP）不会被覆盖，安装会停止并提示用 `--prefix /opt/<名字>` |
| 配置 | `/etc/vpp/`，VPP 系统的 `/etc`：`router.conf`（VPP 启动参数）、`router.vpp`、`router.env`、`dnsmasq.conf`（dnsmasq 的 LAN 配置，相当于普通系统的 `/etc/dnsmasq.conf`） |
| 状态 | `/var/lib/vpp-router/`（原驱动记录 `nics.orig`、配置备份、DHCP 租约） |
| 服务 | `vpp-router.service`、`vpp-router-dnsmasq.service`，面板 `vpp-monitor.service`、`vpp-interfaces.service`、`vpp-wireguard.service`、`vpp-firewall.service`、`vpp-system.service`，装了 Gate 时 `gate-admin.service`，可选的 `vpp-router-sing-box.service` 和 `vpp-proxy.service`（Gate 自己的服务由它的 install.py 安装，`--uninstall` 不删） |
| 面板状态 | `/var/lib/vpp-monitor/`（密码哈希、证书），`/var/lib/vpp-interfaces/`、`/var/lib/vpp-system/`（待确认的改动），WireGuard 配置 `/etc/vpp/wireguard/`，系统页的收包设置和调速器 `/etc/vpp/system.json` |
| 源码和构建目录 | `/usr/local/src/vpp-router/` |

按本机编译的软件使用 `/usr/local`，私有库目录为 `vpp-router`。2026-11 以前的版本装在 `/opt/vpp-router/`，重新安装或 `--uninstall` 时整个删除。

可选启用 IPv6-PD：VPP 在 WAN 通过 DHCPv6-PD 获取前缀和通过 RA 学习默认路由，
在 LAN 网关接口（`loop0` 或直接配网关的网口）消费一个 /64，由 `vpp-router-sync.service`根据租约的有效期
通过 RA/SLAAC 向 LAN 发布及撤销前缀。`/etc/vpp/router-sync.json` 随配置生成（旧的 `router-pd-sync.json` 重新配置时转换后删除）；
重新配置会备份旧文件。需要上游提供 PD 和 RA 默认路由，不能同时在同一个 WAN 上
运行其他 PD 客户端。此功能不配置 IPv6 DNS 或 IPv6 防火墙，也不提供下级路由器的
DHCPv6-PD 委派服务；仅有一个 /64 时也无法再分出独立 /64 给下级路由器。

LAN 默认还有一个固定的 IPv6 ULA 网段（安装时问，默认启用）：按 RFC 4193 随机生成一个
`fdxx:xxxx:xxxx::/64`，LAN 网关接口用其中的 `::1`，并通过 RA 宣告（VPP 不会自动宣告接口地址的网段），
不依赖上游 IPv6，也不随委派前缀变化。重新安装时从 `router.vpp` 读回，网段不变；记在
`router.env` 的 `LAN_ULA`。装了 Gate 时，ULA 写进 Gate 的 `lan_prefixes`，LAN 网关接口写进
`lan_interfaces`（Gate 跟随其上的委派前缀），已有的 Gate 配置会补上这两项并重启 Gate；
sing-box 的 Fake-IP 同时分配 IPv6 地址池 `2001:2::/48`。

除默认的 `ipsec-ike-punt`、`pppoeclient`、`nat-ei-context` 外，`plugins/` 下的插件须用 `VPP_EXTRA_PLUGINS` 显式选择；插件目录必须提供 `CMakeLists.txt`。

PPPoE 拨号：WAN 方式选 3，输入账号和密码（不能含空格；重新运行时默认沿用 `router.vpp` 里的，密码直接回车表示不改）。
WAN 口（单臂时是 `port0.100` 这样的子接口）只承载 PPPoE，`create pppoe client ... name pppoe0` 建的 `pppoe0`
拨通后得到 IPv4 地址、默认路由和对端 DNS，MTU 1492，插件自己修正 TCP MSS。拨号行带 `ip4-hint-file /var/lib/vpp-router/pppoe0.ip4`：插件把会话的 IPv4 地址记在这里，重拨、VPP 重启和整机重启后在 IPCP 里请求原地址，委派前缀也由 vpp-router-sync 用前缀提示要回原来的（`ipv6.pd_hint_file`），按会话分配的运营商多半会给回，LAN 不用重新编址。NAT、IPv6-PD、IPsec 服务器的 WAN、
vpp-wireguard 开监听端口的接口都用 `pppoe0`。启用 IPv6-PD 时，VPP 的 RA 收发和 SLAAC 只支持以太网接口，
`pppoe0` 收不到 RA，所以拨号行带 `add-default-route6`，由插件把 IPv6 默认路由装到 IPv6CP 对端的链路本地地址；
LAN 前缀照样由 `dhcp6 pd client pppoe0` 取，`pppoe0` 自己没有全局 IPv6 地址，转发不需要。`pppoe0` 上不写
`ip6 nd ... ra-suppress` 和 SLAAC：前者在 PPPoX 接口上报错，VPP 执行启动文件到报错的一行就停，后面的配置都不生效。
拨号行还带 `ip4-hint-file /var/lib/vpp-router/pppoe0.ip4`：插件把会话的 IPv4 地址记在这个文件里，下一个会话
（重拨、VPP 重启、整机重启）在 IPCP 里请求它；按会话分配地址的 BRAS 常常会给回原地址，不给就照常用它给的。
IPv6 的委派前缀同样由 `vpp-router-sync` 记住并请求（`ipv6.pd_hint_file`，VPP 补丁 0060）。
光猫要改成桥接，由路由器拨号。账号密码写在 `router.vpp` 里，所以这个文件（和 `/var/lib/vpp-router/router.vpp.bak`）只给 root 读。
`pppoeclient_plugin.so` 总是编译和加载，面板也能在别的接口上新建拨号；插件的来源、本仓库的修改和实测见
[plugins/pppoeclient](../../plugins/pppoeclient/README.md)。

`nat_ei_context_plugin.so` 也总是编译和加载。NAT44-EI 不按出口选外部地址：多个出口各自把地址加进池时，
一部分内网地址（比如 10.x 的 VPN 客户端）会带着另一个出口的地址出去，回包回不来。vpp-firewall 在运行时给每个
出口一个自己的地址池（loopN、路由表 N 和出口当前的地址，动态地址也跟着变，映射照常保留，见
[tools/vpp-firewall](../../tools/vpp-firewall/README.md) 的“NAT44-EI 多出口”），router.vpp 里的写法不变。要 VPP 有
worker 线程，没有 worker 的机器上它不接管，多出口请用 NAT44-ED。插件只在这些命令用到时才挂进接口的功能链，ED 下也加载，
在系统页切换 NAT 模式不用改插件。

源码按 `patches/README.md` 中的地址下载并校验 SHA-256，从源码包重新解开再打补丁。编译完成后在 `/usr/local/src/vpp-router/build.key` 记下编译指纹（源码版本和校验和、补丁和平台文件、所选 PMD、编译器版本、编译步骤本身）；再次运行安装时指纹不变且构建目录完整，就复用上次的编译结果，例如编译后安装或配置失败时，重跑约 1 分钟。`--rebuild` 强制重新编译。

构建依赖包含 `libunwind-dev`（Debian/Ubuntu）或 `libunwind-devel`（RPM 系统），用于调用栈和内存分配追踪。配置阶段未找到该开发库时安装器会停止，避免出现 `memory-trace` 已开启却无法记录分配调用栈的构建。

## 历史：2026-11-09 RK3588 开发板 TAP offload 与 DNS 故障修复

RK3588 开发板部署普通 TAP 的 VPP GSO 后，曾同时打开 Linux TAP 的 TX checksum offload。
这会使 dnsmasq 发往 `vpp-lan` 的 UDP DNS 回复带着未完成的校验和，抓包出现
`bad udp cksum`；此时 `vpp-egress-gate.service` 仍可能显示 `active (running)`，
但它的本地 DNS 查询已经报 `i/o timeout`，所以服务状态不能代替 DNS 健康检查。

当前配置按用途分离：

- 普通 TAP：`tap2000`、`tap2010`、`tap2480`、`tap2490`、`tap3901`。VPP 侧
  `gso-enabled=1`、`csum-enabled=1`；Linux 侧 `tx-checksumming=off`、
  `generic-segmentation-offload=on`、`generic-receive-offload=on`、
  `tcp-segmentation-offload=off`。
- IPsec 专用 TAP：`tap4061`。VPP 侧 GSO/CSUM 均关闭；RK3588 开发板 namespace 对端
  `rk3588-ipsec/eth2-dpdk.100` 的 `tx/gso/gro/tso` 全部关闭。

修复时在线关闭普通 TAP 的 TX checksum offload，无需重启 VPP。验证应同时覆盖 Linux offload、VPP TAP 状态和真实 DNS 查询：

```sh
sudo ethtool -k vpp-lan
sudo ip netns exec rk3588-ipsec ethtool -k eth2-dpdk.100
sudo vppctl show tap
dig +short @10.61.20.2 example.com
sudo journalctl -u vpp-egress-gate.service --since '30 seconds ago'
```

从路由器本机直接查询 `@10.61.20.1` 不经过 LAN 入站 DNAT，不能作为客户端 DNS
路径测试；应从 LAN 客户端测试，或在路由器上直接查询 `10.61.20.2`。两份现场备份均位于设备的 `/var/lib/vpp-rk3588/history/` 下。
