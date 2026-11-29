# vpp-router-sync

一个守护进程负责 VPP 路由器上随运行状态变化的配置：IPv4 WAN 跟随、IPsec 端点地址、
IPv6-PD（PPPoE 重绑、LAN RA 前缀、VPN IPv6 池）。服务 `vpp-router-sync.service`，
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
- `ipv6` 节其他可选项（撤销时长、IPsec 池、NAT66、主机地址）见 `deploy/ipv6/README.md`。
- 旧的平铺格式（`router-pd-sync.json`、`pd-sync.json`）载入时自动转换；安装器重新配置时
  转换一次并删除旧文件。

状态文件保持原来的平铺字段（`managed`、`pool_prefix`、`vpp_generation` …），WAN 部分在
`wan.follow`、`wan.ipsec` 下。

## 测试

- 单元：`tests/unit/test_router_sync_*.py`
- 集成（root，独立命名空间）：`tests/integration/integration_wan_switch.py`，
  加 `--ipv6` 跑 PPPoE 上的 IPv6-PD 场景。
