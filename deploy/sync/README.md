# vpp-router-sync

一个守护进程负责 VPP 路由器上随运行状态变化的配置：IPv4 WAN 跟随、IPsec 端点地址、
IPv6-PD（PPPoE 重绑、LAN RA 前缀、VPN IPv6 池）。服务 `vpp-router-sync.service`；
旧的 `vpp-router-pd-sync.service` 单元和别名在升级时删除。

```
router-sync.py --config /etc/vpp/router-sync.json   运行
router-sync.py migrate ...                         手动规划/执行一次 WAN 迁移
router-sync.py convert-config FILE                 把旧 pd-sync 配置显示成分节格式
```

## 结构

每轮读取一次 VPP 状态，再依次运行互相独立的协调器；每个各自记录状态和重试，
一个失败不影响其他（IPsec 命令失败不会重置 RA，没有 PD 租约不妨碍 WAN 跟随）。

| 模块 | 作用 |
| --- | --- |
| `routersync/daemon.py` | 主循环、信号、锁、状态文件，按顺序运行协调器 |
| `routersync/snapshot.py` | VPP CLI 读取：每条 show 命令每轮最多一次、按需执行，解析集中在这里 |
| `routersync/wan.py` | WAN 跟随：IPv4 默认路由换出口时迁移配置，重指 IKE punt（IPv4、IPv6）和 NAT identity mapping，运行站点钩子 |
| `routersync/migrate.py` | WAN 相关配置文件的规划和原子替换（WireGuard、router.env）；防火墙由 vpp-firewall 自己跟随（`@wan`、默认路由接口都算 WAN） |
| `routersync/ipsec.py` | 端点接口（router.env 的 `IPSEC_WAN`/`IPSEC_WAN6`）地址变化时运行 IPsec 地址命令 |
| `routersync/ipv6.py` | PPPoE 新会话和上游重新编址时重绑 DHCPv6-PD，LAN 前缀的发布、续期和撤销 |
| `routersync/vpnpool.py` | VPN IPv6 池：主机地址、NAT66、IPsec 地址池文件和路由 |
| `routersync/delegation.py` | 向 LAN 上的下游路由器委派前缀：DHCPv6-PD 服务端和到委派前缀的路由 |
| `routersync/gso.py` | 给每个 VPP 接口加 `feature gso`，让 GSO TAP 交来的 64 KiB TCP 段在出口切成包 |
| `routersync/config.py` | 配置分节、校验、旧格式转换 |
| `routersync/atomic.py` | 原子写文件 |

IPsec 池计算（`tools/ipsec/ipsec-prefix-sync.py`）和 NAT66 核对（`tools/vpp-egress-nat.py`）
属于各自的工具，这里按安装位置加载。

参照 VyOS/TNSR 的做法：配置按接口名引用（NAT `interface address`、WireGuard
`source_interface`），地址变化不改配置；协调器按“观测值 + 配置文件身份”的签名判断，
输入不变就不做任何事，失败不记签名，下一轮重试。PPPoE 每个新会话都重新初始化 DHCPv6-PD，
与 VyOS PPPoE `ipv6-up` 每次重启 dhcp6c 相同。

作为下游路由器时（PD 来自 LAN 上另一台路由器），WAN 上出现新的全局 /64 也重新初始化
DHCPv6-PD：上游自己换了前缀（PPPoE 重拨）会立刻在 RA 里通告新的链路前缀，却要等下游下一次
Renew（最长 T1）才给新的委派前缀，这段时间 LAN 用的是上游已经不路由的前缀。RA 带来新前缀时
上游已经拿到新租约，这时重新申请就能拿到新前缀。RFC 8415 的 Reconfigure 需要认证，VPP 客户端
不支持。只有已经编过址的 WAN 再多出一个前缀才算：启动和 VPP 重启后的第一个 RA 不算，ULA 不算，
旧前缀会作为已弃用地址留在 WAN 上直到有效期结束。手工给 WAN 加全局 IPv6 地址也会重绑一次，
上游给回同一个前缀，LAN 地址短暂经历一次撤销再发布。

## 配置 `/etc/vpp/router-sync.json`

```json
{
  "vpp_socket": "/run/vpp/cli.sock",
  "state_file": "/run/vpp-router-sync/state.json",
  "interval_seconds": 2,
  "wan":   {"config_dir": "/etc/vpp", "state_dir": "/run/vpp-router-sync/wan", "wireguard_unit": "vpp-wireguard.service"},
  "ipsec": {"command": ["vpp-router-ctl", "ipsec"]},
  "ipv6":  {"enabled": true, "wan_interface": "wan0.100", "lan_interface": "loop0",
            "prefix_group": "wan-pd", "pppoe_pd": false,
            "ra_max_interval_seconds": 10, "withdraw_seconds": 12}
}
```

- 没有 `wan` 或 `ipsec` 节就不运行对应协调器；`ipv6.enabled: false` 关闭 PD、RA 和 VPN IPv6 池，
  但 `ipv6.wan_interface` 仍保留：WAN 跟随用它作 IPv6 IPsec 端点。
- 整个文件只有一个 `wan_interface`（在 `ipv6` 里），面板移动 PD 时就地改它。
- `ipsec.interfaces` 只在没有 `wan` 节时使用（没有 router.env 指出端点）。
- `wan.on_change`（可选，命令数组）：站点自己的钩子。主出口切换、VPP 重启和同步服务启动时，
  在补好 IKE 监听之后运行，环境变量 `WAN`（当前主出口）、`PREVIOUS_WAN`（之前的，启动时为空）、
  `REASON`（`switch`、`vpp-restart`、`start`）。失败时下一轮重试，所以脚本要能重复执行。
  只有某台设备才需要的事（例如它自己的 VPN 布局）放在这里，不进通用代码；思路同 VyOS 的 PPP
  `ip-up.d` 和 dhclient exit hook。
- `routes_file`（安装了面板时为 `/run/vpp-router-sync/routes.json`）：默认路由变化时写入 table 0 的
  `0.0.0.0/0`、`::/0` 经过的接口，以及本进程 PID 和 CLI socket 的 inode。vpp-firewall 读它，
  不再自己查这两条路由（那个 API 会让 worker 停一下）；写入者不在或 VPP 重启过，它就自己查。
- `ipv6.pd_hint_file`（安装器写 `/var/lib/vpp-router-sync/pd-hint.json`）：记下租到的委派前缀，PPPoE 新会话
  时用前缀提示要回它（VPP 补丁 0060），见 `deploy/ipv6/README.md`。只在前缀变化时写；写不了只记警告。
- `ipv6.downstream_pd`（可选）：向下游路由器委派前缀，见下一节。
- `ipv6.nat66_policy_file`（可选）：WireGuard 对端的静态一对一 NAT66 策略，前缀变化、撤销和恢复时更新映射
  （`PD前缀:66::/80`），见 `deploy/nat66/README.md`。
- `gso.enabled`（安装器写 `true`）：给每个接口（`local0` 除外）加一次 `feature gso`，新建的接口下一轮补上，
  VPP 重启后重新检查。安装器把 `vpp-host` 和 Gate 的 `gate-tproxy` 建成 `gso gro-coalesce` 的 TAP：Linux
  和 VPP 之间传整段 TCP 而不是一个个包，本机程序（sing-box、Gate 等）收发的开销减半以上。VPP 只在有
  `feature gso` 的接口上把这种大包切开，自己从不开启；没有它的出口会原样发出：不开 GSO 的 TAP 丢掉、
  IPsec 整包加密成超过 MTU 的 ESP（IPv6 不能分片，隧道里的 IPv6 就不通）、不支持 TSO 的网卡发出没人收的帧。
  `gso-ip4/6` 排在 `ipsec4/6-output-feature` 之前，所以 IPsec 拿到的已经是切好的包。对不是大包的报文和本身
  能收大包的接口，这个节点什么都不做。`set interface feature gso … enable` 重复执行会在 `ip4-output`、
  `ip6-output` 上挂两次，所以先看 `show interface features`，并且只由这个服务开启。
- `ipv6` 节其他可选项（撤销时长、IPsec 池、NAT66、主机地址）见 `deploy/ipv6/README.md`。
- 旧的平铺格式（`router-pd-sync.json`、`pd-sync.json`）载入时自动转换；安装器重新配置时
  转换一次并删除旧文件。

状态文件保持原来的平铺字段（`managed`、`pool_prefix`、`vpp_generation` …），WAN 部分在
`wan.follow`、`wan.ipsec` 下。

## 向下游路由器委派前缀

运营商委派的前缀常常比 /64 大（/60、/56），LAN 只用其中一个 /64。LAN 上的另一台路由器
（第二台 VPP 路由器、家里的无线路由器）可以用 DHCPv6-PD 再要一个前缀。VPP 只有 PD 客户端，
dnsmasq 也不委派前缀，所以服务端在这里实现（RFC 8415，只做 IA_PD）。

```json
"ipv6": {..., "downstream_pd": {"enabled": true}}
```

| 键 | 默认值 | 说明 |
| --- | --- | --- |
| `enabled` | `false` | 需要 IPv6-PD 开着（`ipv6.enabled`）；安装器问“向 LAN 上的下游路由器委派前缀”时写入 |
| `interface` | `ipv6.host_interface` 或 `vpp-host` | 监听的 Linux 接口，在 LAN 网桥里的那个 TAP |
| `prefix_length` | `64` | 每个客户端分多大（48–64） |
| `first_subnet` | `1` | 从上游前缀的第几个子网开始分；0 号通常是 LAN 自己的 /64 |
| `lease_seconds` | `3600` | 生存期上限；T1、T2 是首选生存期的 1/2 和 4/5 |
| `lease_file` | `/var/lib/vpp-router-sync/delegations.json` | 客户端（DUID+IAID）和子网序号的对应，只在分配变化时写 |

- 接收线程在接口上监听 UDP 547（`ff02::1:2`），收到就回；VPP 路由由每轮的协调器加删，
  所以一个新租约最多等一轮（`interval_seconds`）才有路由。
- 到委派前缀的路由经客户端的 link-local 地址（它发消息的源地址）：`ip route add <前缀> via <fe80::…> <lan_interface>`。
  租约到期、客户端 Release、上游前缀变了，路由就删掉；VPP 重启后重新加。
- 已加路由的委派前缀写在状态文件同目录的 `delegated.json`（`/run/vpp-router-sync/delegated.json`，
  `{"prefixes": [{"prefix": …, "interface": <lan_interface>}]}`），变化时更新，关掉委派时删除。
  vpp-egress-gate 读它，把这些网段当作客户端网段；它不再从 VPP 导出路由表，那会让 worker 停几毫秒。
- 每个客户端记住同一个子网序号，重启或上游前缀变化后还是同一个位置。任何 VPP 接口的地址
  所在的子网和 `first_subnet` 之前的子网都不分出去。
- 生存期不超过上游租约剩余的时间。上游前缀变了，客户端下一次 Renew/Rebind 拿到新前缀，
  旧前缀以生存期 0 一起告知。本同步服务作为下游时，看到 WAN 上的新前缀就立刻重新申请，不等 T1。
- Solicit 带 Rapid Commit 时直接回 Reply。不服务中继消息；IA_NA/IA_TA 不归它管：和 IA_PD
  一起来的 IA_NA 回 NoAddrsAvail，不含 IA_PD 的消息不回（留给 dnsmasq）。
- dnsmasq 用 `bind-interfaces` 时也绑定 547（无状态 DHCPv6），两边都设了 `SO_REUSEADDR`/`SO_REUSEPORT`，
  组播都能收到。
- 没有认证：LAN 上的任何设备都能要前缀，最多分完上游前缀里的子网。

## 测试

- 单元：`tests/unit/test_router_sync_*.py`
- 集成（root，两个命名空间加 veth）：`tests/integration/integration_dhcpv6_pd.py`，DHCPv6-PD 服务端的真实 socket
- 集成（root，独立命名空间）：`tests/integration/integration_wan_switch.py`，
  加 `--ipv6` 跑 PPPoE 上的 IPv6-PD 场景。
