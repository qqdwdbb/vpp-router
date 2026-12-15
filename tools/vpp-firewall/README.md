# vpp-firewall

管理 VPP 路由器从 WAN 进来的流量：IPv4 端口转发、开放给路由器本机的端口、WAN 上的 ping，以及有状态的 IPv6 入站防火墙。以 root 运行，只在本机 Unix socket 上提供接口，由 `vpp-monitor` 转发（面板的“防火墙”页面）。

VPP 不保存运行时加的 NAT 映射和 ACL，它的启动 CLI 文件里也没有这些规则，所以规则存在 `/etc/vpp/firewall.json`，每次修改同时改文件和运行中的 VPP，VPP 重启后由本程序装回去。

## 构建和安装

```sh
make                                   # 生成 dist/vpp-firewall-linux-{arm64,amd64}
sudo install dist/vpp-firewall-linux-arm64 /usr/local/bin/vpp-firewall
sudo install -m 644 vpp-firewall.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now vpp-firewall
```

单元文件里的 `--vpp-unit vpp-router.service` 是安装器装的 VPP 服务，其他部署改成实际的单元名。VPP 需要 `nat44_ei` 和 `acl` 插件（安装器都启用）。

## 参数

| 参数 | 默认值 | 说明 |
|---|---|---|
| `--socket` | `/run/vpp-firewall/firewall.sock` | 面板连接的 socket |
| `--config` | `/etc/vpp/firewall.json` | 规则 |
| `--api-socket` | `/run/vpp/api.sock` | VPP API socket |
| `--vpp-unit` | 无 | 配置 VPP 的 systemd 单元，它变成 active 后立即装回规则。不设置时等 VPP socket 存在满 30 秒 |
| `--routes-file` | `/run/vpp-router-sync/routes.json` | `vpp-router-sync` 写的默认路由接口；文件不在或过期时直接问 VPP。空字符串表示总是问 VPP |
| `--exits-state` | `/run/vpp-firewall/exits.json` | 本次 VPP 运行里哪些出口用了自己的地址池（见“NAT44-EI 多出口”），本服务重启后接着用 |

## WAN 接口

下面这些接口都是 WAN，只增不减，新出现的上行口不会因为配置文件里的列表写得早而漏掉过滤：

- NAT44 翻译出站流量的接口（`set interface nat44 ei out ... output-feature`，NAT44-ED 为 `set interface nat44 out ... output-feature`，面板接口页的“设为出口”）；
- table 0 的 `0.0.0.0/0` 和 `::/0` 经过的接口，比如 PPPoE 拨号后带 `::/0` 的 `pppoe0`，即使它没有设为 IPv4 出口。Gate 的默认出口用 `0.0.0.0/1` 和 `128.0.0.0/1` 两半，不改这两条，所以隧道出口不会因此算作 WAN；
- 配置文件 `"wan_interfaces"` 里写的接口，可以写通配，比如 `["pppoe*", "port0.*"]`，用来加入没有 NAT 也不带默认路由的上行口。

某个带默认路由的接口不是上行口时，写 `"wan_exclude": ["接口或通配"]` 把它去掉。页面在每个 WAN 后面注明它是怎么认出来的（配置文件、NAT 出口、默认路由）。

端口转发和本机端口只能开在 NAT 出口上：映射要用 NAT 地址池里的接口地址，在别的接口上 VPP 不会让它生效。

### 主出口 `@wan`

规则的接口可以写 `@wan`：IPv4 默认路由经过的接口（有多条路径时，沿用上次选的那个，否则取第一条）。DHCP 和 PPPoE 之间切换时规则跟着走，不用改配置文件，`vpp-router-sync` 也不再改写 `firewall.json`。面板新建规则默认选它；多 WAN 时要把规则固定在某个出口，就选具体接口。升级后第一次取得 IPv4 默认路由时，写着当时主出口名字的规则改成 `@wan`（只改一次，记为 `wan_role_migrated`），写着其他接口的不变。

### 接口变化

ACL 和 NAT 映射挂在 VPP 的接口编号上。接口删掉重建（比如删除再新建 PPPoE）后编号变了，VPP 也已经删掉了挂在旧接口上的映射。本服务每 2 秒检查一次接口列表和两条默认路由，每 10 秒加上 NAT44 出口，有变化就把所有规则重新装一遍，包括端口转发的静态映射，不管有没有开过滤。检查不列 NAT 映射，尽量不让 worker 停下：

- 到 VPP 的 API 连接一直保留（VPP 重启或连接失效时重连）：每次新建连接，VPP 都要停住 worker 把整张消息表发过来，RK3588 上约 0.5 毫秒，RK3568 上约 2 毫秒；
- 接口列表的 API 是 mp-safe 的，不停 worker；
- 默认路由取自 `vpp-router-sync` 写的 `/run/vpp-router-sync/routes.json`（`--routes-file`），它每轮本来就读这两条路由。文件的写入进程不在了，或者 VPP 在文件写好之后重启过（CLI socket 换了），就自己用 `ip_route_lookup` 查，这个 API 不是 mp-safe，每次让 worker 短暂停一下（barrier）；
- NAT44 出口列表也不是 mp-safe，只在接口页“设为出口”时才变，所以每 10 秒才读一次，设出口后最多 10 秒生效。

规则只挂在 WAN 接口上，局域网、隧道、TAP 不受影响，改错了也不会断开局域网上的面板，所以修改立即生效，没有 60 秒确认。

## NAT44-EI 多出口

NAT44-EI 不按出口选外部地址：池里不绑路由表的地址有几个，它就从（内网地址 mod 池大小）开始找，用经过的最后一个空闲地址。两个出口各自把地址加进池（`nat44 ei add interface address`）时，一部分内网地址会带着另一个出口的地址从这个出口出去，上游不会把回包送回来，比如 10.x 的 VPN 客户端经 PPPoE 出去时用了以太网 WAN 的地址。

有两个以上出口（开了 EI output feature 的接口）时，本服务给每个出口一个自己的地址池，用 `plugins/nat-ei-context`（安装器总是加载）：loopN 和路由表 N（N 从 100 起，取 VPP 里没有的表、loopN，也不是别的池地址绑定的表）、出口当前地址 `tenant-vrf N`、`pool receive` 和 `nat44 ei context 出口 loopN`。从这个出口出去的流量算作表 N 的，表 N 的池只有出口自己的地址；表 N 的默认路由回到表 0 查，反向转换后的回包照常路由。除 context 和 pool receive（只有 CLI，经 API 的 `cli_inband` 执行）外都走二进制 API。

- 都在运行时做，不写启动文件：出口照旧按安装器和面板的写法写在 router.vpp 里（`add interface address` 加 output feature），VPP 每次启动后由本服务接管登记。重新生成 router.vpp 不影响。
- 出口地址变了（DHCP 换租约、PPPoE 重拨）就换池里的地址，动态地址的出口和静态的一样用。每 2 秒按接口编号读一次出口的 IPv4 地址（mp-safe），出口或地址变了才做完整核对。另外每 30 秒核对一次登记、地址池和路由表，不读映射。
- 映射：删掉登记时 EI 会删掉解析到这个地址上的所有静态映射和 identity mapping（端口转发、IKE 的 500/4500、WireGuard 监听端口），而接口不再登记后，地址变化时 EI 也不再重新解析按接口写的映射。所以本服务替 EI 做这两件事：接管时按地址写的映射加回，按接口写的在地址上加一份副本（之后按接口删除时副本一起删掉）；地址变化时旧地址上的副本和按旧地址写的映射删掉，在新地址上加副本。端口转发的 inside VRF 与所属出口的 context 表一致，新建转发也使用该表；已有的默认表映射自动迁移（出口或地址变化、本服务或 VPP 重启时检查；其他程序后来加的，等本服务下次完整读取映射时发现，比如改规则或打开页面，不为此定时读取，因为列映射会让 worker 停几毫秒），避免入站和回包落在不同 NAT 会话、回包源端口被动态改写。identity mapping 保留原表。映射的端口在这期间被动态会话占了时，删掉那条会话再加。
- 不管的出口：已经有别人建的 context 的（手写的多出口配置）、vpp-wireguard 在 `wireguard.json` 的附加命令里设 NAT 的、配置 `nat_exits.exclude` 里的。只有一个出口时什么都不做；接管过的出口在别的出口取消后保持原样（单独也能用）。
- 出口取消（不再有 output feature）或接口删除时，它的 context、池地址、loopN 和表 N 一起删掉；按接口写的映射留成请求，和 EI 对没登记的接口一样（EI 只把带端口的映射放在池地址上）。释放出口前，按接口写的转发请求恢复默认表；还是出口、只是加进了 `exclude` 的，恢复登记，映射重新放回地址上。
- 要 VPP 有 worker 线程：没有 worker 时 `nat-ei-context-exit` 会丢掉 EI 转换后的包（见插件 README），这时什么都不做。NAT44-ED 按出口选地址（补丁 0034），也什么都不做。没加载插件时同样不做。
- 状态在 `GET /firewall` 的 `nat_exits`：`status`（`ready`、`single`、`not-ei`、`needs-workers`、`needs-plugin`、`error`）、各出口的 `table` 和 `address`、不管的出口 `unmanaged`。
- VPP 刚启动后，本服务应用规则之前（`--vpp-unit` active，或 socket 出现满 30 秒），出口还是 EI 自己的登记方式。

## 端口转发（IPv4）

`nat44 ei add static mapping ... external <WAN 接口>`（NAT44-ED 为 `nat44 add static mapping`，用 VPP 运行的插件的 API）：转发跟着接口地址走，DHCP 换了地址也不用改。系统页切换 NAT 模式后 VPP 重启，本服务按新插件把转发和本机端口装回。

- 协议 TCP、UDP 或两者。NAT44 的静态映射只能一个端口一条，端口段一一对应展开成单个映射：一条规则最多 1024 个端口，端口转发和本机端口合计最多 4096 个映射（TCP、UDP 各算一个）。每个映射占 VPP 一点主堆，VPP 重启后要一个个装回。
- EI：转发的外部端口不再参与动态 NAT 的端口分配。只有一个 WAN 地址又转发大段端口时，局域网出站能用的端口相应变少。
- EI：外部端口正被动态 NAT 会话占用时，VPP 拒绝这个映射，整条规则撤回，页面指出被占用的端口。动态会话的端口分布在 1024 以上的整个范围，一个 WAN 地址上有上千个会话时（RK3588 开发板实测约 2000 个），新加一大段高端口几乎一定撞上几个，要等那些连接结束；1024 以下不分配给动态会话。
- ED 不预留端口：动态会话按完整的连接（两端地址和端口）区分，转发的外部端口也可能被动态会话用来连别的目的地，加转发不会因为端口被占用而失败。
- NAT44 的 API 不是 mp-safe：VPP 列出静态映射时停住所有 worker，直到列完。N1 上 4096 个映射一次要停 20–40 ms。所以每 10 秒的检查（开着 IPv6 防火墙、禁 ping、来源限制或 LAN 阻断时）只读 identity mapping，不读也不对比静态映射，静态映射只在修改规则和 VPP 重启时完整读取并装回。页面每 5 秒刷新，静态映射缓存一分钟（VPP 重启后立即重读），其他程序新加的转发最多晚一分钟显示。

N1（4×A53，VPP 只有主线程）上实测（2026-11-20）：一条 1024 端口的 TCP+UDP 转发（2048 个映射）加入用 0.76 s，加到 4096 个用 1.0 s，删除 0.7–1.0 s，期间 VPP 的响应延迟最大 12–20 ms；4096 个映射占主堆约 0.8 MiB，删除后回到原值；VPP 重启后 6.4 s 应答，8.8 s 全部装回。
- 内部地址要在 VPP 某个非 WAN 接口的 IPv4 网段里（局域网、隧道对端都可以），不能是 VPP 自己的地址、网络地址或广播地址。
- 外部端口不能和已有的映射冲突，包括其他程序加的（WireGuard 的监听端口、IPsec 的 500/4500）。
- 同一个内部地址、端口和协议只能转发一次：NAT44 的静态映射也按内部地址和端口区分，第二条会被拒绝，WAN 还没有地址时 VPP 甚至会收下它但永远不生效。
- 局域网里的设备用 WAN 地址访问转发的端口（回环，hairpin），要在安装时或面板接口页打开 NAT 回流（默认关，见 `docs/nat44-offload-hairpin.md`），否则不通，要用内部地址。
- 路由页选了其他默认出口时，转发的回包从那个出口出去，转发不能用（见 `tools/vpp-egress-gate/README.md` 的“默认出口”）。
- Linux 主机上的服务（SSH 等）在局域网一侧，转发到它的管理地址即可。

## 路由器本机端口

### 可选的配置文件过滤条件

端口转发可带 `sources`（IPv4 网段列表），例如 `"sources": ["198.51.100.0/24"]`。只放行这些来源访问该转发端口，其余来源由 WAN 入站 ACL 拒绝；未写时保持原有行为。需要 ACL 插件。

`lan_deny` 可声明独立的 LAN 目的地址阻断，例如 `[{"interface":"loop0","destination":"203.0.113.0/24","protocol":"tcp"}]`。它只作用于指定的非 WAN 接口，其余 LAN 流量保持放行。默认没有此类规则；它不设置出口或策略路由。

`lan_deny` 用 VPP 的输入分类表（`ip4-inacl`、`ip6-inacl`）实现，不用 ACL 插件：

- 同一种掩码（目的前缀长度，是否限定协议）的规则放进一张表，表连成链挂在接口的三层输入上；命中就丢弃，没命中的包继续走接口上的其他特性。匹配从 IP 头开始，与接口是否带 VLAN 无关。
- 不建会话，每个包按掩码查一两次哈希。2026-12-12 在 RK3588 的 A55 worker 上，原来的 ACL 每个上传包约 225 ns（1.8 GHz）；而且 ACL 插件挂在网桥 BVI（如 loop0）的输入上时会顺带挂到它的 L2 输入，路由器发进局域网的每个下载包也要再查一遍，又是约 200 ns。分类表只在三层输入上生效。同一块板子换成分类表后 `ip4-inacl` 每个上传包约 117 ns（1.2 GHz，约合 1.8 GHz 下 78 ns），下载包约 24 ns（只是没有表的接口上走过一下）；1.2 GHz 时上传 1776–1820 → 1909–1917 Mbit/s，下载 2180–2244 → 2270–2275 Mbit/s。
- 表里每一项的 opaque 是 `0x66776c6e`，本程序据此认出自己的表，只改、只删这些表；接口上已有别的程序挂的输入分类表时报错，不覆盖。旧版本留下的 `vpp-firewall-lan:` ACL 会被删掉。
- 挂上后检查接口的特性顺序：`ip4-inacl` 必须排在 NAT、`dns-intercept` 和 `abf-input` 之前，否则 Gate 的 DNS 劫持或策略路由可能让包绕过阻断，此时报错。VPP 26.06 的默认顺序满足要求。
- IPv6 只看固定头的 next header：带扩展头（分片、逐跳选项）的包限定了协议的规则匹配不到，不限定协议的规则不受影响。
- 每 10 秒的检查只读有规则的接口；没有规则时不读分类表，删除规则留下的表在修改、启动或接口变化时清理。

状态接口的 `applied` 表示配置已应用到当前 VPP 实例，供依赖服务等待端口预留完成。

`nat44 ei add identity mapping external <WAN 接口> <协议> <端口>`（NAT44-ED 为 `nat44 add identity mapping`），给 VPP 自己监听的端口开口，比如手动建的 WireGuard。NAT44 默认丢弃 WAN 上不属于任何会话的包，没有这一行 VPP 收不到。页面同时列出其他程序加的 identity mapping（vpp-wireguard、IPsec），只读。其他程序的映射里连续的端口合成一行显示，比如 coturn 的 1000 个中继端口。IPv6 防火墙给本机端口放行时，连续的端口也合成一条 ACL 规则。

## WAN 上的 ping

关闭后在 WAN 的入站 ACL 里丢弃 ICMP echo request 和 ICMPv6 echo request（type 8、128），路由器自己和局域网主机的 IPv6 地址都不再响应。NAT 后面的 IPv4 主机本来就 ping 不到，不需要按地址区分。

## IPv6 入站防火墙

用 acl 插件的 reflexive ACL，带 tag `vpp-firewall-in`、`vpp-firewall-out`：

- **WAN 出站**：IPv4 permit，IPv6 `permit+reflect`。局域网和路由器发出的 IPv6 连接建立会话，回程由会话放行。
- **WAN 入站**，按顺序：（ping 关闭时）丢弃 echo request；IPv4 permit，交给 NAT；ICMPv6 错误、echo reply、邻居发现（1–4、129、133–137），ping 打开时加 echo request（128）；DHCPv6 回复（UDP 547 → 546）；本机端口（所有 identity mapping，目的地址是 WAN 自己的全球 IPv6 地址，有 UDP 500 时同时放行 ESP）；放行规则；最后丢弃其余 IPv6。
- 接口上已有别人挂的 ACL 时保持在前面，本程序的放在后面。
- 开着 ACL 时每 10 秒读一次 WAN 的地址和映射，WAN 的 IPv6 地址变了（SLAAC、DHCPv6）、其他程序新开了端口，规则跟着更新；没变化时不写 VPP。

放行规则写主机的完整地址或一个前缀，协议 TCP、UDP、两者或全部，端口可以是端口段。运营商换了委派前缀后，写死的地址要跟着改。

### 开销

acl 插件挂到接口上后对 IPv4 和 IPv6 一起生效，WAN 上进来的每个 IPv4 包也要查一次 ACL（第一条就命中 permit）。

出站 ACL 对 IPv4 只有一条全部放行，而 IPv4 permit 不建会话，查它没有意义，所以本程序挂好出站 ACL 后把 `acl-plugin-out-ip4-fa` 从接口的 `ip4-output` 上取下来，IPv6 的节点不动。没有 `nat_ei_context` 时，NAT44-EI 转换过的包本来就直接交给 `interface-output`，不经过出站 ACL；面板设了第二个出口后用它的输出链，每个出站 IPv4 包都回到特性链上，也就都要查一次，取下节点省的是这一次。

- 接口的出站方向有别人的 ACL，或者入站方向有别人的 ACL（它可能是靠会话放行回程的）时不取，照常检查。
- 别人的 ACL 后来才挂上时，ACL 插件不会自己把节点加回来。本程序下一次检查（最多 10 秒后）才加回，这之前它对 IPv4 不生效。
- 取下节点失败只是没有省下这次查询，记一行日志，防火墙照常工作。

N1（Cortex-A53，单个 VPP 线程，计时器 24 MHz）上用 iperf3 4 条流经端口转发实测：吞吐在开和关之间没有可见差别（都在 650–770 Mbit/s，受测试路径限制）；`acl-plugin-in-ip4-fa` 每个入站 IPv4 包约 8.6 个计时器周期（约 0.36 微秒），是 `nat44-ei-out2in`（约 6.1，0.25 微秒）的 1.4 倍左右。包速率高的部署要算上这一项。只关闭 ping 时同样会挂上入站 ACL，代价相同。

### 局限

- VPP 重启到规则装回之间有几秒没有过滤（N1 上 VPP 应答后 1 秒内装回）。
- 会话按 acl 插件的默认超时回收，表满时新的出站连接不建会话，回程会被丢弃。

## 配置文件

```json
{
  "block_ping": false,
  "ipv6_firewall": true,
  "wan_interfaces": ["pppoe*"],
  "wan_exclude": [],
  "forwards": [{"id": 1, "name": "web", "protocol": "tcp", "interface": "@wan", "external_port": 8080, "internal_ip": "10.61.30.10", "internal_port": 80}],
  "ports": [{"id": 2, "name": "wg", "protocol": "udp", "interface": "port0.100", "port": 51820}],
  "ipv6_rules": [{"id": 3, "name": "nas", "protocol": "tcp", "address": "2001:db8:1::10", "port": 443}],
  "next_id": 4,
  "wan_role_migrated": true,
  "nat_exits": {"table_base": 100, "exclude": []}
}
```

`wan_interfaces`、`wan_exclude` 见上文“WAN 接口”，`@wan` 见“主出口”。`nat_exits` 可以不写（默认开）；`"disabled": true` 关掉，`table_base` 改起始表号，`exclude` 按名字或通配留出不管的出口，见“NAT44-EI 多出口”。

VPP 里的映射带 tag `vpp-firewall`，ACL 带上面的两个 tag，本程序只改带自己 tag 的项，别的不动。直接改文件后重启服务生效。

每次修改都写入服务日志（`journalctl -u vpp-firewall | grep audit`）。VPP 拒绝修改的一部分时，已做的部分撤回，文件不改。

## 接口

| 路径 | 内容 |
|---|---|
| `GET /firewall` | WAN 接口和地址、开关、规则（含其他程序的映射）、可转发到的网段、VPP 读取错误和应用错误 |
| `POST /firewall/forward` | `{"name","protocol","interface","external_port","last_port","internal_ip","internal_port"}`，`interface` 留空用第一个 WAN，`internal_port` 为 0 时同外部端口 |
| `POST /firewall/port` | `{"name","protocol","interface","port","last_port"}` |
| `POST /firewall/ipv6/rule` | `{"name","protocol","address","port","last_port"}` |
| `POST /firewall/delete` | `{"id"}`，三种规则共用 |
| `POST /firewall/ping`、`/firewall/ipv6` | `{"allow"}`、`{"enable"}` |

面板从 `/api/firewall/*` 转发过来，出错时返回 409 和 `{"error": "原因"}`。

## 测试

```sh
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -c -o dist/vpp-firewall.test .
# 把 dist/vpp-firewall.test 复制到 Linux 主机上运行
```
