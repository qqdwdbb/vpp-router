# vpp-router-sync

一个守护进程负责 VPP 路由器上随运行状态变化的配置：IPv4 WAN 跟随、IPsec 端点地址、
IPv6-PD（PPPoE 重绑、LAN RA 前缀、VPN IPv6 池）、NAT44-EI 多出口的地址池。服务 `vpp-router-sync.service`，
旧名 `vpp-router-pd-sync.service` 是它的别名。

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
| `routersync/ipv6.py` | PPPoE 新会话重绑 DHCPv6-PD，LAN 前缀的发布、续期和撤销 |
| `routersync/natexits.py` | NAT44-EI 多出口：每个出口一个自己的地址池，跟随出口地址 |
| `routersync/vpnpool.py` | VPN IPv6 池：主机地址、NAT66、IPsec 地址池文件和路由 |
| `routersync/config.py` | 配置分节、校验、旧格式转换 |
| `routersync/atomic.py` | 原子写文件 |

IPsec 池计算（`tools/ipsec/ipsec-prefix-sync.py`）和 NAT66 核对（`tools/vpp-egress-nat.py`）
属于各自的工具，这里按安装位置加载。

参照 VyOS/TNSR 的做法：配置按接口名引用（NAT `interface address`、WireGuard
`source_interface`），地址变化不改配置；协调器按“观测值 + 配置文件身份”的签名判断，
输入不变就不做任何事，失败不记签名，下一轮重试。PPPoE 每个新会话都重新初始化 DHCPv6-PD，
与 VyOS PPPoE `ipv6-up` 每次重启 dhcp6c 相同。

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
            "ra_max_interval_seconds": 10, "withdraw_seconds": 12},
  "nat_exits": {"config_dir": "/etc/vpp", "table_base": 100, "exclude": []}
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
- `ipv6` 节其他可选项（撤销时长、IPsec 池、NAT66、主机地址）见 `deploy/ipv6/README.md`。
- 旧的平铺格式（`router-pd-sync.json`、`pd-sync.json`）载入时自动转换；安装器重新配置时
  转换一次并删除旧文件。

## NAT44-EI 多出口（`nat_exits`）

NAT44-EI 不按出口选外部地址。池里不绑路由表的地址有几个，它就从（内网地址 mod 池大小）开始找，
用经过的最后一个。两个出口各自把地址加进池（`nat44 ei add interface address`）时，一部分内网地址
会带着另一个出口的地址从这个出口出去，上游不会把回包送回来；10.x 的 VPN 客户端最先碰到，其他
地址也一样。

有两个以上出口（开了 NAT44-EI output feature 的接口）时，这个协调器给每个出口一个自己的池
（`plugins/nat-ei-context`，安装器总是加载）：

```
ip table add N
create loopback interface instance N
set interface ip table loopN N
set interface state loopN up
ip route add 0.0.0.0/0 table N via ip4-lookup-in-table 0
nat44 ei add address A tenant-vrf N          A：出口当前的地址
nat44 ei context 出口 loopN
nat44 ei pool receive A 出口
```

先删掉出口的 `add interface address` 登记（地址随之离开池），再建上面这些。从这个出口出去的流量
算作 loopN 的表 N 的，表 N 的池只有出口自己的地址；反向转换后的回包回到表 0 路由。

- 都在运行时做，不写启动文件：出口照旧按安装器和面板的写法（`add interface address` 加 output
  feature）写在 router.vpp 里，VPP 每次启动后由这里接管；重新生成 router.vpp 不影响。
- 出口地址变了（DHCP 换租约、PPPoE 重拨）只换池里的地址，动态地址的出口和静态的一样用；
  出口暂时没有地址时表 N 的池为空。地址变化时这个出口上的 NAT 会话重建（`add interface address`
  本来也这样）。
- N 从 `table_base`（默认 100）起，取 VPP 里没有的表、没有的 loopN、也没有池地址绑定的表；同一次
  VPP 运行里记在状态文件，同步服务重启后沿用，context 不会开两次。
- 不管的出口：别人已经给了 context 的（手写的多出口文件，比如 RK3588 开发板的 loop10）、
  vpp-wireguard 在 `wireguard.json` 的附加命令里设 NAT 的、以及 `exclude` 里的。它们在状态的
  `unmanaged` 里列出。
- 只有一个出口时什么都不做；已经接管的出口在别的出口取消后保持原样（单独也能用）。出口取消或删除
  时，它的 context、池地址、loopN 和表 N 一起删掉。面板取消出口时登记已经被接管，就只删 output
  feature（撤销时重新登记，下一轮再接管）。
- NAT44-ED 按出口选地址（VPP 补丁 0034），这里什么都不做（状态 `not-ei`）。
- 要 VPP 有 worker 线程。没有 worker 时 `nat-ei-context-exit` 会把 EI 转换后的包按 `cursor-mismatch` 丢掉（EI 不经 handoff 时，快路径和慢路径把特性链游标停在不同位置），所以这时什么都不做，状态 `needs-workers`，日志里警告一次；这种机器用 NAT44-ED。
- 每轮读一次 `show nat44 ei interfaces`；出口和地址不变时，其他 show 命令每 30 秒才读一次。
- VPP 刚启动、第一轮还没跑的几秒里，出口还是旧的登记方式。

状态在 `nat_exits` 下：`status`（`ready`、`single`、`not-ei`）、各出口的 `table` 和 `address`。

状态文件保持原来的平铺字段（`managed`、`pool_prefix`、`vpp_generation` …），WAN 部分在
`wan.follow`、`wan.ipsec` 下。

## 测试

- 单元：`tests/unit/test_router_sync_*.py`
- 集成（root，独立命名空间）：`tests/integration/integration_wan_switch.py`，
  加 `--ipv6` 跑 PPPoE 上的 IPv6-PD 场景。
