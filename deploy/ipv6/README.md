# VROUTER IPv6 PD、RA 与 VPN 地址池

下文涉及设备的地址、MAC 和 PCI BDF 为示例，请按目标设备配置替换。

现在 WAN 的委派前缀由 VPP 自己的 DHCPv6-PD 客户端获取（PPPoE 上同样），LAN 前缀的发布、IPsec 地址池和
NAT66 的跟随由 `vpp-router-sync` 完成，前缀提示让 VPP 重启后拿回原来的前缀；安装器按选项配置，见
[安装说明](../install/README.md)。下文关于 Linux dhcpcd、`/opt` 迁移目录和“未切换生产网络”的描述是迁移时的记录。

## 同步器

代码在 `deploy/sync/`（服务 `vpp-router-sync`，结构和配置见 `deploy/sync/README.md`）。
本目录的 `pd-sync.py` 只是旧入口，转到 `deploy/sync/router-sync.py`，旧的平铺配置在载入时转换。
下文描述其中 IPv6-PD 部分（`routersync/ipv6.py`、`routersync/vpnpool.py`）的行为。

## 自动同步

同步器读取 VPP `wan-pd` 租约及 LAN BVI 实际消费的 /64，
确认指定 WAN 有 IPv6 默认路由后发布 PIO：

- 获取前缀时先发 L=1/A=0、短 valid lifetime 且 preferred lifetime=0 的 PIO，清除客户端可能缓存的 on-link
  路由；等待超过一次最大 RA 周期后，发布 L=0/A=1 的 SLAAC PIO。
- PIO 有效期/首选期来自租约剩余时间；同前缀续租只刷新变化的到期时间。
- 只发布实际配置到 BVI 的前缀。重叠期保留仍有效的 PIO，VPN 池继续使用当前
  首选且已消费的前缀；旧前缀撤销后切换至新前缀，不根据未消费的新 PD 猜地址。
- 前缀撤销、失效或指定 WAN 默认路由消失时，发送 L=1/A=1、preferred lifetime=0 的 PIO，撤销 on-link 路由并废弃旧 SLAAC 首选地址，
  同时撤销 VPN
  IPv6 池，保留原 IPv4 池。
- 撤销的 PIO 一直宣告到客户端可能不再首选它为止：取 VPP 最后宣告的首选期到期时刻，但至少
  `deprecate_seconds`（默认 6 小时，覆盖镜像 LAN 地址的 RA，例如 dnsmasq `constructor:` 给的 6h），
  最多 `deprecate_max_seconds`（默认 3 天）。只发一两个 RA 时，错过的客户端（休眠、Wi-Fi 丢包）会一直用
  旧前缀做源地址，而运营商已经不再路由它。客户端按前缀更新地址的 lifetime，不管 RA 来自哪个路由器，所以
  VPP 的 RA 也废弃从 dnsmasq 学到的地址；dnsmasq 2.90 自己不会持续宣告废弃的前缀（只在 vpp-host 的地址
  消失时短暂发一次），它也不会再把它宣告成首选：vpp-host 的地址同样被 VPP 的 RA 废弃了。
- 只宣告最近撤销的 4 个旧前缀，更早的直接删除 PIO：每次重拨都换前缀，而客户端容量有限（macOS 每接口 16 个前缀，
  Linux 每接口 16 个地址，一个前缀至少占两个），旧前缀太多时客户端会忽略新前缀，IPv6 全断。
- VPP 把写明的有限 lifetime 从配置时起倒数，到 0 时记 BUG 日志，所以撤销期间每
  `deprecate_refresh_seconds`（默认 30 分钟）重新下发一次，valid 最多 7200 秒（客户端反正只接受把 valid
  降到 2 小时，RFC 4862 5.5.3 e），撤销期结束后删除 PIO。
- 状态在 `/run` 里：同步程序重启后按原来的结束时刻接着宣告；VPP 重启后（CLI socket 变了）撤销中的前缀
  立即重新下发，结束时刻不变；重启期间消失的前缀（重启前发布过、重启后不再委派）同样开始撤销。整机重启后
  `/run` 清空，这些记录也没有了。
- 状态存放 `/run`，只有状态变化才写 RAM 文件。同一 VPP 下重启同步程序会复用
  状态，不重新清除工作中的前缀。CLI socket 更换后重新建立发布状态。
- VPP 读取失败时保留最近状态并重试，不把命令失败当成没有租约。

PPPoE WAN 设置 `pppoe_pd: true`（安装器自动生成）。同步器等待 IPv6CP 的本地/对端
链路本地地址就绪；没有租约时重新初始化 DHCPv6-PD，之后在 PPP 会话或本地地址变化时
再次初始化。VPP 的 DHCPv6 重传缓冲区缓存源地址，若在 IPv6CP 完成前启动，可能一直
使用协商前的地址而无法取得前缀。同步服务自身重启时保留已有租约，不重复初始化。
会话断开期间保留上一个会话标识：重拨后即使 VPP 里旧租约还没过期，也会重新初始化（与 VyOS
PPPoE `ipv6-up` 每次重启 dhcp6c 相同，T4391）。以前断线时把标识清空，重拨被当成同步器
重启，旧租约在时不重绑，DHCPv6 继续用旧链路本地地址续租，前缀可能一直拿不回来。

`pd_hint_file`（安装器写 `/var/lib/vpp-router-sync/pd-hint.json`）：租到的委派前缀变化时写进这个文件，
PPPoE 新会话重新初始化 DHCPv6-PD 时用 `hint` 要回它（VPP 补丁 0060，RFC 8415 18.2.1 的前缀提示）。
按会话分配前缀的运营商这样在 VPP 重启、重拨和整机重启后多半给回同一个前缀，LAN 不用重新编址。它不在
`/run` 里，整机重启后也在。上游重新编址时的重绑不带提示：那时要的是新前缀。VPP 没有 0060 时拒绝带提示的
命令，同步器改用不带提示的，之后同一个 VPP 进程不再尝试。不设这一项就不记也不提示。

可选 `ipsec_config` 使用现有 `tools/ipsec/ipsec-prefix-sync.py` 的池计算与
原子写入函数，更新两个 `rightsourceip`，保留 IPv4、认证及其他配置。
证书/`%default` 的 IPv6 范围仍是 `前缀::100–前缀::200`（包含两端），排除已有有效 DHCP 租约。
`eap-mschapv2` 保持唯一本地地址（例如 `fd42:1111:2222:60::/64`），不领取公网 PD。
该 ULA 的互联网出口由 ABF 621 经 `loop10` 送到 VPS `fd42:1111:2222:20::1`。VPS 把 `fd42:1111:2222:60::/64` 与 wg8 `fd42:1111:2222:70::/64` 路由到 `::3`，源地址 mark `0x1` 经 `wg1` FULLCONENAT 出网（与 IPv4 `10.61.50.0/24` 相同），不走 AWS `ens5`。`vrouter_lease_tproxy` 仍对这两段源地址 return，避免偶发送到 `br-mgmt` 的内层进 LAN TPROXY。LAN ULA、LAN PD 与拦截的公共 DNS 仍留在 table-0 FIB。
配置内容不变时不写磁盘。可配置 `ipsec_reload_command` 命令数组；加载失败会
重试，但本次没有设置该项，也没有重载生产 strongSwan。

## VPP 续租标志修复

VPP 26.06 的 `ip6_ra_update_secondary_radv_info` 原来在续租刷新 lifetime 时，
把已配置 PIO 的 L/A/enabled 标志重置为默认值。仅靠定期 CLI 改回 off-link
仍会留下客户端学习 on-link 路由的窗口。

`docs/history/patches/ip6-ra-preserve-pd-flags.patch` 让续租保留已有三项标志。
`build/history/build-ip6-ra.py` 复制单个源码文件、复用原编译参数和其他对象，
只重编该对象并链接隔离 `libvnet`，不修改原源码、构建对象或安装目录。
产物 `/opt/vpp-vrouter-migration/ipv6-pd/lib/libvnet.so.26.06.0`，SHA256：
`d7bf4e00a790b9c679564867a2c547ec143fdf551bcd502de6e237991c03a91b`。

VPP 进程本身必须优先加载该目录；`vpp-runtime.conf` 是待整合的 service drop-in。
只设置同步程序的环境不能修复已运行的 VPP。集成测试读取 VPP `/proc/PID/maps`
确认真正加载了隔离库，并抓取实际 RA 验证反复续租后仍为 L=0/A=1。

## 部署准备

- `native-pd.vpp.conf.example`：VPP WAN SLAAC/RA 默认路由、原生 DHCPv6-PD、
  LAN BVI 前缀消费与 ULA；替换实际 WAN 接口名，不能直接附加到生产网络。
- `pd-sync.json`：将 `WAN_INTERFACE` 替换为真实 VLAN 100 接口名，核对 BVI。
  未替换时程序拒绝启动。默认 LAN RA 最大周期 10 秒，清除等待 12 秒；
  同步程序的 `ra_max_interval_seconds` 必须与 VPP RA 配置一致。
- `vrouter-pd-sync.service`：迁移时的单元，现在由安装器装的 `vpp-router-sync.service` 取代。状态使用
  RuntimeDirectory，不添加定时器或持久磁盘状态。
- 生产运行时配置为 `/etc/vpp/ipsec.conf`，由基础部署配置生成，并由 PD 同步器在
  原文件上更新动态公网地址池。测试使用独立临时配置。旧的
  `/opt/vpp-vrouter-migration/private-ipsec/ipsec.conf` 仅作为部署输入，不是运行时读取路径。

## 验证与剩余工作

`tests/integration/integration_vrouter_lan_services.py --workers 0|2 --ipv6` 使用隔离 VPP、
受控 PD/RA 上游和现有 LAN/DNS TAP，自动发布由独立同步进程完成，测试不再
显式写公网 PIO。验证初次获取、重复续租、抓包 L/A 标志、客户端无公网 on-link
路由、前缀变更、零 lifetime 撤销、旧地址不再首选、自动选择源地址、重新获取、
同步进程重启和池文件 mtime。
同时验证客户端公网 IPv6 转发、Linux DNS ULA 可达及既有 IPv4 DHCP/DNS/WAN。
`--tproxy` 可组合验证共享 TAP 的 IPv4/IPv6 TCP/UDP 代理。

`tests/unit/test_router_sync_ipv6.py` 检查租约过滤、首选期过期、上游默认路由消失、读取
失败保留状态、配置稳定及进程恢复；原 IPsec 池单元测试继续复用。

IPv6 DNS 的 RDNSS/DHCPv6 公布与 gate IPv6 监听已完成隔离验证，配置见
`../lan-services/` 与 `../dns-route-gate/`：Linux 仅持固定 ULA、关闭 RA 接收
和自动配置，辅助 RA 不发布默认路由或公网前缀。WireGuard wg0 NAT66 已接入同一 PD 同步进程，详见 `../nat66/README.md`。
仍需整合完整防火墙，以及 VPP IPsec SA/回程路由和 strongSwan 控制面。更新池文件不等于
已经建立 IPsec 数据路径。本轮未连接实际运营商 PD，也未切换生产网络；
正式切换还须停用原 Linux PD 客户端并决定是否保留 DUID/IAID。

IPsec 接入联测增加 `ipsec_pool_routes`：池与 LAN 共用 /64 时，自动安装池范围
的更具体路由到 WAN 默认网关，使回包命中 WAN SPD。记录位于同一 `/run` 状态，
前缀撤销/网关变化清理旧路径，VPP socket 变化重建。实际 PD/EAP/重连验证和
非重启式 starter 重载边界见 `../ipsec/README.md`；生产 reload 命令仍未配置。

Linux 透明代理也需要池范围的更具体回程路由，否则重启后学习到的 LAN /64
直连路由可能使代理回复尝试对 VPN 客户端进行邻居发现。启用 `ipsec_pool_routes`
时，可另设 `host_interface` 和 `ipsec_host_gateway`，分别指定 Linux 到 VPP 的
接口及固定 IPv6 下一跳（例如 `vpp-host` 和设备的 VPP ULA 网关）。同步器会将
同一公网地址池的范围安装到 Linux，使用 metric 100；随前缀变化先添加新路径再
删除旧路径，撤销时清理，并在同步服务重启后重新应用。状态记录为
`ipsec_host_routes`。此配置使用固定 ULA 下一跳，不把动态公网前缀写死在启动单元中。
未设置 `ipsec_host_gateway` 时不管理 Linux 地址池路由。
