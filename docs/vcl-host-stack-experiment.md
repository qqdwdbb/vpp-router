# sing-box 接入 VPP Host Stack（VCL）实验

2026-12-09 在 R66S（RK3568，单核 A55 VPP worker，VPP 26.06，sing-box 1.14.3）上做的实验：
让 sing-box 不经 TAP 和内核，直接用 VPP Host Stack（VCL）接管客户端连接、从 VPP 连出上游。

结论：功能可行，但在这类硬件上比现有的 GSO TAP + 内核 TPROXY 方案更慢、更费 CPU，不采用。
实验代码和两个 libvnet 补丁没有进仓库，本文记录做法、数据和发现，供以后在别的硬件上重测时参考。

## 计划与完成情况

| 阶段 | 内容 | 状态 |
|---|---|---|
| 1 | VPP TCP 透明接管 | 完成（C 测试程序） |
| 2 | VPP UDP 透明接管 | 完成（C 测试程序） |
| 3 | Go `net.Conn` / Dialer 封装 VCL | 原型完成 |
| 4 | VCL 事件循环与线程 | 原型完成：一个 `LockOSThread` 线程做全部 VCL 调用 |
| 5 | sing-box `vpp` 入站 / 出站 | 原型完成：按端口列表接管 |
| 6 | 批量 I/O、FIFO 调优 | 未做：第 5 步的性能数据已说明不值得继续 |

## 测试程序

**C 测试程序**（阶段 1、2）：一个二进制三种模式。

- `proxy`：链接 libvppcom，在给定端口监听，取原始目的地址后连过去中继。
- `server`：内核 socket，回显时带上自己被连到的地址。
- `client`：并发开很多 TCP 连接和 UDP 流，逐个核对原始目的地址、数据完整性和回包源地址。

**测试环境**：脚本起一个一次性 VPP（独立 runtime-dir、API 前缀和 `main-core`），不碰正在运行的 vpp-router。
三个网络命名空间经 VPP tap 相连：客户端、VPP + 代理、服务端。服务端把 198.18.0.0/15 和
2001:db8:18::/48 设成本地路由（AnyIP），充当"互联网"。

**Go 原型**（阶段 3–5），即 `vpp-sing-box`：

- `vcl` 包：一个锁定 OS 线程的事件循环，负责 `vppcom_app_create`、VCL epoll 和全部会话调用；Go 侧通过命令队列加 eventfd 唤醒与循环交互。
  - VCL 配置需要 `use-mq-eventfd`：循环空闲时用 Linux epoll 等 `vppcom_worker_mqs_epfd()`，不忙等。
  - `Conn` 实现 `net.Conn`（超时、`CloseWrite`）。收、发缓冲各 256 KiB 上限，收满后暂停读 FIFO，形成背压。
- sing-box：用 `inbound.Register` / `outbound.Register` 注册 `vpp` 类型。
  - 入站：选项为 `tcp_ports`、`udp_ports`、`vrf`、`vrf6`、`ipv6`、`udp_timeout`。会话本地地址作为 `metadata.Destination`，然后交给 `RouteConnectionEx` / `RoutePacketConnectionEx`，效果等同 tproxy 入站。
  - 出站：`SET_VRF` 后从 VPP 直接连出；域名用 sing-box 的 DNS 路由解析。
- 对照组按 Gate 现在的结构搭：VPP GSO TAP、nft TPROXY、原版 sing-box 的 tproxy 入站和 direct 出站。

## 功能结果

C 代理（打 0056 + 0057 后）：

- TCP IPv4/IPv6、已连接 UDP、无连接 UDP（IP_PKTINFO）全部通过。
- 512 条 TCP（半关闭）加 256 个 UDP 流的并发用例通过。
- 未监听端口不被接管；NAT44-ED 原始目的地址也通过。

不打补丁时：

- 并发用例时好时坏：开 pcap 加压时 8 轮里 4 轮有客户端挂住，见 0056。
- NAT 用例失败，见 0057。

vpp-sing-box 路由接管模式 5/5 通过：TCP IPv4/IPv6、已连接 UDP、512 TCP + 256 UDP 并发、未监听端口不接管。会话在 20 秒内全部回收。

## 性能结果

relay 进程固定在 cpu0，iperf3 在 cpu1，每项 10 秒。

| | 300 Mbit/s 时 relay CPU | 300 Mbit/s 时全系统 CPU | 最大吞吐 |
|---|---|---|---|
| GSO TAP + 内核 TPROXY + 原版 sing-box | 约 18% | 约 285–292% | 600–650 Mbit/s |
| vpp-sing-box（VCL） | 58–65% | 312–335% | 320–400 Mbit/s |

全系统 CPU 里约 120% 是空闲时就有的固定开销（VPP 轮询等）。

VPP 自身的运行统计：

- TAP 方案 643 Mbit/s 时 VPP 约 72% 忙。
- VCL 方案 343 Mbit/s 时 VPP 约 79% 忙。主要开销在 `session-queue`（约 33%）和 `tcp4-established`。

换算下来，VCL 方案下 VPP 每字节的开销约是 TAP 方案的 2.1 倍，单个 A55 worker 大约到 430 Mbit/s 饱和。

**原因**：

- TAP 开了 GSO/GRO 之后（cb0b8b9），VPP 只转发 64 KiB 的大段，内核和 sing-box 的开销都很低。
- VCL 方案里 VPP 要为客户端和上游两条连接各跑一套完整 TCP，FIFO 还要多拷贝，全部压在唯一的 worker 上。

更早的 Host Stack 评估里 VCL 能省一半 CPU，是因为那时 TAP 还没开 GSO。

**值得重测的情况**：VPP 有多个空闲 worker，或者 TAP 无法开 GSO 的机器。

## 发现

**接管方式**

- 转发的包不会进 VPP 传输层，要用路由把目的网段指到本机：`ip route add <前缀> table <vrf> via local`。
- IPv6 必须写 `via local ip6`。不写时路径协议默认 IPv4，IPv6 包被送进 `ip4-receive` 当作畸形 IPv4 丢掉，而且没有任何 IPv6 计数。
- TCP 的 SYN-ACK 和 UDP 回包都以原始目的地址为源，回程不需要额外配置。

**只接管已监听的端口**

- 监听查找依次试（目的地址, 端口）、（0, 端口）、（目的地址, 0），没有（0, 0）这一步。
- VCL 的 `app-proxy-transport-tcp/udp` 接的是"一个地址的所有端口"，不是"所有目的地址"。
- 全端口接管要改 `session_lookup.c`，UDP 还要按端口注册 `udp_dst_port`。

**原始目的地址**

- 路由接管时就是会话本地地址（`VPPCOM_ATTR_GET_LCL_ADDR`），IPv4/IPv6 都能用。
- `VPPCOM_ATTR_GET_ORIGINAL_DST` 只在 NAT44-ED DNAT 后有用，限制很多：
  - 需要 `session { nat44-original-dst-enable }`，VCL 配置里写 `app_original_dst`。
  - 只支持 IPv4，NAT 查找写死 fib 0。
  - 26.06 返回的是 16 字节的 `::a.b.c.d`，不设 `is_ip4`。

**无连接 UDP**

- 每读一个数据报，`GET_LCL_ADDR` 给出它的目的地址和端口。
- IPv4 回包用 `vppcom_session_sendto` 带 `VCL_IP_PKTINFO`。这个 TLV 只拷 4 字节，所以 IPv6 要先 `SET_LCL_ADDR`。

**VRF**

- `VPPCOM_ATTR_SET_VRF` 的值是 FIB 下标，不是表号。
- 监听有效；连接时被忽略，见 0057。

**半关闭只有 2 秒**

- 收到对方 FIN 后，VPP TCP 的 `closewait_time` 默认 2 秒。到时应用还没关就直接关连接，未发完的数据也被丢掉。
- 中继要把上游的回应送完，2 秒常常不够：并发时客户端收到截断的数据或 RST。
- 需要在启动配置里设 `tcp { closewait-time 60 }`。

**VCL 用法上的坑**

- `vppcom_session_accept` 接出的会话默认阻塞，要传 `O_NONBLOCK`，否则写满 FIFO 时整个事件循环卡住。
- VCL epoll 的水平触发是模拟的，每次 `epoll_ctl` 都要穿过 cgo 进 VCL。原型最初每个事件都 `EPOLL_CTL_MOD` 一次，只有 53 Mbit/s。
- 会话报过 EPOLLHUP/EPOLLERR 后 VCL 会把事件掩码清零。重新注册会让 VCL 立即再报 HUP，事件循环空转，命令队列饿死，会话关不掉。
- 正确的用法：
  - 边沿触发（EPOLLET），每个会话只注册一次。
  - 写到 EAGAIN；注册了 EPOLLOUT，FIFO 满时 VCL 才会通知。
  - 每轮循环只处理一批事件。一批满 256 个时，其余事件留在 VCL 内部，下一轮不要睡眠。

**测试环境**：veth + `create host-interface`（af_packet）在并发压测下 TX 环卡死，改用 tap。

## libvnet 补丁（未进 series）

两个补丁都只改 libvnet，上游 master 的代码相同。测试时重编的库只通过 `LD_LIBRARY_PATH` 给一次性 VPP 用。

**0056 `tcp: stay in LAST_ACK until the FIN is acknowledged`**

- 问题：LAST_ACK 收到任何可接受的 ACK 都会关连接。对方半关闭后，VPP 在最后的数据被确认时发 FIN；对方看到 FIN 之前发的重复 ACK 随后到达，也让连接关掉。
- 后果：这个 FIN 如果丢了，就再也不重传，对方永远停在 FIN-WAIT-2。
- 修法：

```c
/* src/vnet/tcp/tcp_input.c，tcp_rcv_ack_no_cc () 通过之后、置 CLOSED 之前 */
if (tc->snd_una != tc->snd_nxt)
  goto drop;
```

**0057 `session: honor the vrf of an app connect request`**

- 问题：`session_mq_connect_one ()` 只把 `mp->vrf` 写进 `sep.peer.fib_index`，随后 `session_endpoint_update_for_app ()` 用 `sep.fib_index`（memset 后是 0）覆盖它，所以连接总在 fib 0。
- 修法：

```c
/* src/vnet/session/session_node.c，session_mq_connect_one () */
a->sep.fib_index = mp->vrf;
```

## 相关项目

[vclnet](https://github.com/aritrbas/vclnet)（Go 的 VCL `net.Conn` 封装）参考价值有限：

- 没有原始目的地址和 VRF 支持。
- 依赖一个导出 `vls_unregister_vcl_worker` 的 VPP 26.10 补丁。
- 只有一次提交，没有许可证文件。

它用一个锁定线程统管 VCL 调用，和本原型的做法一致。
