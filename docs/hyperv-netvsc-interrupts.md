# NetVSC 收包中断与自适应模式

2026-11-30，在 Debian 13 / Hyper-V 主机 `192.168.1.139` 上开发并部署。
基线为 DPDK 26.03、VPP 26.06、Linux `6.12.117+deb13-amd64`。

上游 NetVSC PMD 没有 RX 中断操作；本项目新增：

- `patches/dpdk/0003-net-netvsc-rx-interrupts.patch`：UIO 通知中继、RX 中断启停、
  待收数据复查、停机回调同步及独立收包 eventfd。
- `patches/vpp/0053-dpdk-netvsc-rx-interrupts.patch`：允许 NetVSC 探测 RX 中断。
- `patches/dpdk/0004-net-netvsc-preserve-promiscuous-filter.patch`：全组播操作保留混杂过滤器，
  避免启动后只接收广播/组播和物理口 MAC 的单播，而丢弃 BVI/TAP MAC 的单播。
- 安装器允许 NetVSC 选择自适应模式，启动控制脚本对 `netvsc` 端口执行 adaptive。

首版只支持**primary 进程中一个 RX、一个 TX 队列的合成网卡路径**。请求多队列或已有 VF 时，
中断配置返回 `-ENOTSUP`；配置 RX 中断时不接入热添加的 VF。
未请求 RX 中断的普通轮询和 VF 路径保留原行为。
RX 中断模式拒绝 secondary 进程接入，也拒绝在已有 secondary 时配置中断；
secondary 的通知及清理入口不会操作 primary 进程的私有 fd。

## 通知与休眠握手

Linux `uio_hv_generic` 在 VMBus 回调中先屏蔽 inbound ring，再通知 UIO fd。
该 fd 的读数是 32 位事件计数；控制写入 0 表示屏蔽，1 表示开启。

PMD 的 EAL 回调独占读取原始 UIO fd，应用只读取另一个 64 位 eventfd。
应用 eventfd 使用独立 `RTE_INTR_HANDLE_VDEV`，因此 DPDK epoll 和 VPP 都能按
64 位计数消费，不会与 EAL 线程争读 UIO。回调不解析包、不申请 mbuf、不取得 RX ring 锁。

`rx_queue_intr_enable` 在中断锁下标记 armed、开启 UIO 通知、执行全屏障，然后同时
检查 VMBus RX ring 和软件 RX ring。已有数据时立刻重新屏蔽并写 eventfd，不依赖未来的
空环到非空环边沿；之后到达的数据通过真实 UIO 通知唤醒。

TX cleanup 也能处理 VMBus 消息并把 RX 包存入软件 ring。当数据已从硬件环取走、尚未
发布到软件环时，两次空队列检查可能都看不到它。因此 TX cleanup 在发布数据并释放
RX ring 锁之后也执行一次 pending 检查；它与 arming 使用同一中断锁，覆盖这一窗口。
唤醒是一次性的：屏蔽通知、清除 armed、写 eventfd；只有显式 enable 才再次开启。

锁顺序不交叉：pending 通知发生在释放 RX ring 锁后；arming 和中断回调不取得 RX ring 锁。
停止时先在中断锁下禁止通知，再释放锁并同步注销 EAL 回调，最后关闭 eventfd。
不会持着回调需要的锁等待回调退出，也不会向已关闭 fd 写入。

## MTU 重建导致的真实漏通知

实机 VPP 测试发现：最初独立 PMD 中断测试通过，但 VPP adaptive 下出现一个包的延迟，
UDP 回复要等下一次 TAP 输入才被处理，短 ICMP 测试只有 99/100。

原因是 NetVSC 设置 MTU 时重新映射 VMBus UIO，bus 层把原始句柄类型重设为
`RTE_INTR_HANDLE_UIO_INTX`。EAL 会先读走 32 位计数，再调用 PMD；PMD 再读时得到
`EAGAIN`，没有向应用 eventfd 通知。初始化时曾设为 EXT 并不能覆盖 MTU 重建。

现在每次安装中断回调前都重新设置原始句柄为 `RTE_INTR_HANDLE_EXT`，确保只有 PMD
回调读取 UIO。单元测试模拟这种类型重置，实机测试在 stop/start 之间实际修改 MTU，
验证新 fd 和新回调都继续工作。

## 验证

### 可控时序测试

`tests/unit/test_netvsc_interrupts.c` 编译真实 `hn_intr.c`，使用真实 DPDK ring、
中断句柄和 eventfd，替换 UIO 设备及回调调度。无需 root、网卡、大页或 EAL 初始化。
覆盖已有硬件/软件数据、开启通知同时来包、开启后到达、TX 搬包窗口、轮询期间旧通知、
控制失败、eventfd 饱和、MTU 句柄类型重置、注册失败、secondary 入口保护、同步注销及停止后的调用。
10,000 次 arm/wake 循环、100 次资源创建/销毁通过，fd 数量不增长。

```sh
bash tests/unit/check_netvsc_interrupts.sh /path/to/patched-dpdk /path/to/dpdk-sdk-prefix
```

SDK 需要 `enable_driver_sdk=true`；runner 通过 `ALLOW_INTERNAL_API` 测试 PMD 内部接口。

### 实机独立 PMD

`benchmarks/netvsc_intr_probe.c` 从同一 vSwitch 上的 Linux 管理网卡发送带阶段和序号的
自定义 L2 帧，接收端使用真正的 RX eventfd 阻塞等待，并检测 timeout 后仍有数据的漏唤醒。
8 阶段交替 interrupt/polling，随后 3 次 stop/修改 MTU/start，再次等待通知。

实测 11 × 500 = **5,500 帧全部收到**，重复数和检测到的漏唤醒均为 0。
每个中断阶段约 131～136 次唤醒，短 burst 合并为一次通知。

构建该程序使用打好补丁并安装到私有前缀的 DPDK：

```sh
export PKG_CONFIG_PATH=/path/to/dpdk-sdk-prefix/lib/pkgconfig
cc -O2 -Wall -Wextra -Werror $(pkg-config --cflags libdpdk) \
  benchmarks/netvsc_intr_probe.c $(pkg-config --static --libs libdpdk) -o /tmp/netvsc_intr_probe
```

必须先停止拥有该网卡的 VPP/DPDK 进程，并确认只有目标网卡被允许给测试程序。
本机测试使用 WAN UUID `00000000-0000-4000-8000-000000000004`、Linux peer `eth0`、
64 MiB 大页、`--iova-mode=pa`，停止测试后自动恢复 VPP。不要同时让两个进程接管同一设备。

### VPP 路由及资源

临时 netns 通过 TAP 加入 LAN 桥域，取得 DHCP 租约，再经 NAT/WAN 与 `eth0` 管理 IP
上的临时 UDP echo socket 通信。`benchmarks/netvsc_vpp_udp_probe.py` 控制模式切换；
先预热 ARP，避免普通 polling 冷路由本身的首包 glean 丢包混入通知测试。

| 模式阶段 | UDP 回复 | 平均 RTT | 最大 RTT |
| --- | --- | --- | --- |
| polling | 100/100 | 1.028 ms | 2.417 ms |
| adaptive | 100/100 | 0.571 ms | 1.005 ms |
| interrupt | 100/100 | 0.632 ms | 1.164 ms |
| adaptive | 100/100 | 0.591 ms | 1.061 ms |
| polling | 100/100 | 0.641 ms | 1.954 ms |

所有阶段 late/missing 均为 0；随后 adaptive 下 ICMP 100/100，平均 RTT 0.561 ms，
HTTPS 返回 200，DHCP 获取及续租正常。以上是短测，不是性能容量或长尾保证。

加入 primary/secondary 边界保护后重新编译部署，服务重启后的复测仍为 UDP 500/500、
ICMP 100/100、DHCP 获取及续租正常；HTTPS 登录入口返回预期的 303 跳转。

无主动流量时，各采样 3 秒：worker 从 polling 的 99.99% 降至 adaptive 的 0.67%。
主线程对应为 10.67% 和 9.00%；这是线程 CPU 时间，不是整机功耗测量。

## 当前部署和回退

2026-12-01 排查 Windows 宿主机经内部交换机访问 LAN：Windows（`10.61.30.180`）
可以 DHCP 取址，但 ping 网关和 Linux LAN IP 不通。LAN 的混杂标志显示开启，
实际 RNDIS 接收过滤器已被随后调用的 all-multicast 操作覆盖；VPP 在端口启动时依次
应用 promiscuous、all-multicast，DPDK 自身的配置恢复顺序也相同。
广播 ARP/DHCP 仍到达 VPP，而发往 `loop0`/TAP MAC 的单播在宿主侧被过滤。
重新切换混杂模式后，Windows ARP 回复和业务单播恢复进入 LAN。

补丁 0004 在开启及关闭全组播时保留已启用的 promiscuous，RNDIS 设置失败时返回错误，
不继续更新 VF。回归测试编译真实 PMD 回调，覆盖混杂/非混杂、全组播开关及失败路径：

```sh
python3 tests/unit/check_netvsc_rxfilter.py /path/to/patched-dpdk/drivers/net/netvsc/hn_ethdev.c
```

旧源码在混杂保持断言上失败，修复后通过。已使用 4 线程重建 DPDK/VPP 并原子替换插件；
服务重启后未手动重置混杂模式，Linux 对 Windows 的 ARP 解析和 TCP 135 三次握手成功，
WAN DHCP 与 LAN/WAN adaptive 正常。Windows 不回复从 Linux 发起的 ICMP 探测；
这项结果不能替代 Windows 主动 ping 网关的验收。管理口当前 DHCP 地址为 `192.168.1.138`。

`wan0`、`lan0` 现使用 adaptive；每口仍为 1 RX/1 TX。`router.env` 的
`RX_MODE=interrupt` 是安装器已有的 adaptive 配置键，启动控制脚本会重新应用。
`router.conf` 包含 `session { use-private-rx-mqs }`。管理口 eth0 仍为内核驱动。

```sh
sudo vppctl show interface rx-placement
sudo vppctl set interface rx-mode wan0 polling
sudo vppctl set interface rx-mode lan0 polling
# 恢复：将上面两个命令末尾的 polling 改为 adaptive。
```

替换前的插件、router.conf、router.env、控制脚本保存在 root 私有的
`/var/lib/vpp-router/netvsc-intr-backup/`。需要恢复旧轮询部署时，先停止服务，
把备份插件通过临时文件原子替换到正式插件路径，再恢复上述三个配置/脚本并启动服务；
不能原地写入正在映射的插件文件。

## 2026-12-01 吞吐排查及发送聚合

Windows 宿主机经内部交换机 LAN→VPP→WAN，在 `192.168.1.1` 网页进行下载测速，
报告约 2 Gbps、宿主机 CPU 约 50%。同步采样时 WAN RX/LAN TX 为 2.05～2.26 Gbps，
唯一的 VPP worker 为 98%～99%，LAN TX 有丢包增量。WAN 报告链路速率 2.5 Gbps；
LAN 虚拟口报告 10 Gbps，不能据此认为整条路径都具有 10 Gbps 带宽。
宿主机 CPU 还包含 Windows 测速客户端和 Hyper-V 开销，不能将其整体占用归给 VPP。

原生 PMD 默认 `tx_copybreak=512`，普通 MTU 的大包走单包 VMBus scatter/gather 请求。
当前主机的两个 NetVSC dev 块增加 `devargs tx_copybreak=2048`，让普通 MTU 包也能
在同一次 TX burst 内通过 chimney buffer 聚合，减少请求和 completion 数量。
仍为 1 RX/1 TX、一个 worker、adaptive；不启用 VPP 未确认支持的 external mbuf。

受控测试使用临时 LAN TAP/netns，经 NAT/WAN NetVSC 访问同机管理口上的 iperf3，
4 条 TCP 流，每阶段 8 秒，预热 1 秒。客户端与服务端分别固定到 vCPU 4、5。
这条路径绕过物理 WAN 链路和 LAN NetVSC 收发，不能代替 Windows 浏览器的下载验收。

| 参数 | 模式 | 下载 | 上传 | 上传阶段 WAN TX 丢包 | 上传阶段中断线程 CPU |
| --- | --- | --- | --- | --- | --- |
| 默认 512 | adaptive | 5.105 Gbps | 4.377 Gbps | 1,218 | 21.1% |
| 2048 | adaptive | 4.722 Gbps | 7.513 Gbps | 0 | 5.0% |
| 默认 512 | polling | 5.345 Gbps | 5.335 Gbps | 1,766 | 0% |
| 2048 | polling | 4.938 Gbps | 6.254 Gbps | 0 | 0% |

以上是单轮短测，下载项有波动，且 TCP 测试本身有重传；不宣称全部路径无丢包。
上传阶段 worker 仍接近满核，收益体现为相同 worker 提供更多吞吐。
最终保留 adaptive，避免空闲时持续占用一个核。
Windows 随后用同一网页复测，用户报告下载 **2502 Mbps、宿主机 CPU 49%**；
同步 VPP 端口采样的高位约 2.36～2.46 Gbps，worker 仍约 97%～100%。
网页成绩和端口采样采用不同窗口，不能视为同一个精确测量值。
相较最初约 2000 Mbps、50%，吞吐已达到 2.5 Gbps WAN 的速率水平，宿主总 CPU
占用未显著下降；当前结果只证明吞吐收益，不能替代固定相同速率下的宿主 CPU 对照。
原始结果在主机 `/home/user/netvsc-intr-dev/perf-{baseline,tx-aggregate-2048}.jsonl`。
修改前配置保存在 `/var/lib/vpp-router/netvsc-throughput-backup/router.conf`；
该项为当前主机调优，安装器重新生成 `router.conf` 时需要保留上述 devargs。

未验收：多队列、VF/SR-IOV 中断、设备热拔除、另一台 LAN 虚拟机的端到端流量、
高 PPS/满带宽、长时间随机压力、整机功耗和宿主机重启。VLAN 也仍需单独测试。
