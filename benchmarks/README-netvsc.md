# Hyper-V NetVSC PMD 开发

使用项目相同的 DPDK 26.03 上游 `net/netvsc` PMD。VPP 26.06 本身已注册
`net_netvsc`，支持在 `dpdk { dev UUID { ... } }` 中指定 VMBus 网卡；无需另写
一套 NVSP/RNDIS 协议实现。当前工具先独立验证 PMD，不运行整机路由安装器。

## 构建

Debian 上安装 `build-essential meson ninja-build pkg-config python3-pyelftools
libnuma-dev`。下载并校验与 `deploy/install/vpp-router-install.sh` 相同的
DPDK 26.03 源码，然后运行：

```sh
bash benchmarks/build_netvsc.sh /path/to/dpdk /path/to/build-netvsc
```

默认单进程编译，适用于 512 MiB～4 GiB 的 Hyper-V 动态内存虚拟机。
编译不占用大页；测试前确认至少有 64 MiB 空闲的 2 MiB 大页，并已挂载 hugetlbfs。
大页会占用实际内存，不应按动态内存的最大值预留。

## 有界测试

先检查设备，不进行修改：

```sh
python3 benchmarks/netvsc_trial.py eth1
```

工具要求网卡属于 VMBus 网络设备类、由 `hv_netvsc` 驱动，且接口 DOWN、
没有 IPv4/IPv6 地址、没有路由、没有加入 bridge/bond 等 master。
`eth0` 用于 SSH，不应交给测试。

```sh
sudo python3 benchmarks/netvsc_trial.py eth1 \
  --testpmd /path/to/build-netvsc/app/dpdk-testpmd --seconds 10
```

默认单 RX/TX 队列、2048 个 mbuf、64 MiB 大页、PA IOVA，运行 `rxonly`。
`--mode txonly` 用于发包，`--mode macswap` 用于收到包后交换 MAC 发回。
只有测试口会被设置 `driver_override` 并绑定到 `uio_hv_generic`，不写网络设备
共享的 class `new_id`。正常退出、Python 异常、SIGINT 和 SIGTERM 时停止 testpmd、
解绑 UIO 并恢复原 override 与 `hv_netvsc`。SIGKILL、宿主机故障等无法运行清理流程。
测试不更改大页配置，也不更改路由和网络管理服务配置。

初始化成功只证明驱动能启动。验证收包需要另一个虚拟机或宿主机从同一 vSwitch
发包；验证发包需要对端抓包，不能只凭 testpmd 的 TX 计数判断到达。
上游 NetVSC PMD 不支持 RX 中断，初始测试采用 polling。本项目现提供单通道中断补丁，
实现和实测见 [NetVSC 自适应收包](../docs/hyperv-netvsc-interrupts.md)；中断验证须先应用
`patches/dpdk/0003-net-netvsc-rx-interrupts.patch`，再构建对应 probe。
VLAN 标签由 PMD 放在 mbuf 元数据中，接入 VPP 后需单独验证。

## 安装器接入

`deploy/install/vpp-router-install.sh` 将 Hyper-V 网络设备识别为 `netvsc` 接入方式，
编译 `net/netvsc`（包含小内存下只编译所选 PMD 的情况），生成 UUID 白名单、
`iova-mode pa` 及单 RX/TX 队列配置；纯 NetVSC 配置使用 `no-pci`。
应用项目补丁后可以选择自适应收包，当前部署已启用。
启动控制脚本按设备 UUID 设置 override 并绑定 `uio_hv_generic`，不使用 PCI sysfs。
原状态单独保存在 `$STATE/nics.vmbus.orig`，`--restore` 恢复 `hv_netvsc` 和原 override。
已绑定 UIO 的设备只有存在本安装器的原状态记录时才重新纳入选择列表。

独立测试工具在 `/home/user/netvsc-dev` 构建。随后已完成双口整机安装，验证 DHCP、
DNS、NAT 和 HTTPS 出网，见 [Hyper-V 部署记录](../docs/hyperv-netvsc.md)。
NetVSC 的硬件 MAC 由 Hyper-V 分配，安装器不会执行 PMD 不支持的 MAC 设置命令。
VLAN、多队列和吞吐量仍待验收。

## Debian / Hyper-V 验证记录（2026-11-30）

- Debian 13，内核 `6.12.117+deb13-amd64`，6 vCPU，动态内存 512～4096 MiB，
  测试时实际可见 567 MiB；DPDK 26.03 源码 SHA256 与安装器一致。
- `eth1` UUID `00000000-0000-4000-8000-000000000001`，MAC `00:15:5d:00:00:02`；
  `eth0` 保留管理连接。安装器只读探测能把两张网卡识别成原生 NetVSC。
- 分配 32 个 2 MiB 大页；PMD 名称 `net_netvsc`，链路 UP，报告 10 Gbps
  （虚拟链路值，不是实测吞吐量）、最多 64 个 RX/TX 队列，实际配置 1/1。
- `macswap` 15 秒试跑：RX=6、TX=6、RX/TX errors=0、RX nombuf=0。
  从 `eth0` 注入 80 个带标记帧未观察到标记回包，因此这 6 个包不能认定为
  受控测试帧，端到端回环尚未验收。
- `txonly` 8 秒试跑：PMD TX=8,711,311、TX errors=0；发包端持续超量提交，
  testpmd 同时报告大量未被接受的包，不能把这个计数当作无丢包吞吐或对端到达率。
- testpmd 使用默认 NUMA 分配。初次使用 `--no-numa` 的 txonly 试跑在
  `pkt_burst_transmit` 崩溃，改回默认 NUMA 后上述测试通过。
- 每轮后 `eth1` 恢复 `hv_netvsc`/DOWN，大页数恢复为 0，SSH 保持可用。

参考：[DPDK NetVSC 文档](https://doc.dpdk.org/guides/nics/netvsc.html)。
