# Hyper-V NetVSC 部署记录

2026-11-30，在 Debian 13 主机 `192.168.1.139` 上从源码安装 VPP 26.06、
DPDK 26.03 和项目补丁，使用原生 `net_netvsc` PMD。

| Linux 网卡 | 用途 | VMBus UUID | 部署后驱动 |
| --- | --- | --- | --- |
| eth0 | 管理，192.168.1.139/24 | 00000000-0000-4000-8000-000000000002 | hv_netvsc |
| eth1 | LAN，VPP lan0 | 00000000-0000-4000-8000-000000000003 | uio_hv_generic |
| eth2 | WAN，VPP wan0 | 00000000-0000-4000-8000-000000000004 | uio_hv_generic |

用户确认 LAN 连接独立 Hyper-V 交换机，并开启业务网卡的 MAC 地址欺骗。
NetVSC PMD 不支持设置 MAC，包括设置为当前值；安装器跳过 NetVSC WAN 的
`set interface mac address`，保留 Hyper-V 分配的地址。

## 配置

- WAN：DHCP，实测地址 `192.168.1.141/24`，网关 `192.168.1.1`。
- LAN：桥域 1，`loop0` 为 BVI，网关 `10.61.30.1/24`。
- Linux LAN 接口：`vpp-host`，`10.61.30.2/24`。
- DHCP 地址池：`10.61.30.100`～`10.61.30.199`，网关 `.1`，DNS `.2`，租期 12h。
- NAT44-EI；初始不启用 IPv6-PD、Gate、sing-box、IPsec 服务器和 NAT 回流。
- 每口一个 RX、一个 TX 队列；初次部署为 polling，现已改为 adaptive，见
  [NetVSC 自适应收包](hyperv-netvsc-interrupts.md)。主线程 CPU 1，一个 worker 使用 CPU 2。
- 主堆 512 MiB，预留 128 个 2 MiB 大页；虚拟机动态内存 512～4096 MiB。
- 使用 4 线程完成编译；构建期间观察到实际内存随压力增长。

配置位于 `/etc/vpp/router.conf`、`router.vpp`、`router.env`、`dnsmasq.conf`。
程序安装在 `/usr/local`，源码/构建位于 `/usr/local/src/vpp-router`，安装器源码位于
`/home/user/vpp-netvsc-deploy`。业务网卡原状态单独记录在
`/var/lib/vpp-router/nics.vmbus.orig`。

## 管理

`vpp-router`、LAN DHCP/DNS 和管理服务已配置随系统启动。

```sh
sudo systemctl status vpp-router vpp-router-dnsmasq
sudo vppctl show interface address
sudo vppctl show dhcp client
sudo vppctl show hardware-interfaces
```

面板为 `https://10.61.30.2:9480/`，账号 `admin`。密码由安装时设置，不写入文档。
从管理网络访问可以使用 SSH 转发：

```sh
ssh -L 9480:10.61.30.2:9480 user@192.168.1.139
# 浏览器打开 https://localhost:9480/，面板使用自签证书。
```

需要将业务网卡还给内核时，通过 eth0 管理连接执行：

```sh
sudo /usr/local/sbin/vpp-router-ctl restore
```

## 验证及边界

- VPP 能访问上游网关和 `1.1.1.1`。
- `10.61.30.2` 经 VPP NAT 出网成功，能看到动态转换会话。
- 临时网络命名空间通过额外 TAP 接入桥域 1：DHCP 获取和续租成功，网关、
  DNS、地址池均正确；公网 ping 无丢包；HTTPS 访问 Debian 官网返回 HTTP/2 200。
- 面板 HTTPS 返回登录跳转，配套服务正常运行。
- 临时 TAP、网络命名空间和探测用路由已清理。
- 安装器回归测试 51 项通过，包括 NetVSC 不设置 WAN MAC 的回归断言。
- 限制为一个 TX 队列后，连续两次服务重启成功，WAN 均重新取得 DHCP 地址。
  最初未指定 TX 队列时，VPP 默认建两个队列；动态内存收缩后，额外 VMBus
  通道的连续 4 MiB 内核分配失败（`order:10`、`vmbus_open subchannel failed: -12`），
  表现为 MTU/队列初始化错误。单 RX/TX 队列使用主通道，避免该额外分配。

上述隔离客户端验证覆盖 LAN 桥域、DHCP/DNS、NAT 和 WAN 原生 PMD，未覆盖另一台
虚拟机经 eth1 的完整链路。外部 LAN 终端、多队列、VLAN、性能和宿主机重启仍需另行验收。
