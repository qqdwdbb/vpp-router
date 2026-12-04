# 部署

## 拓扑

一个物理口（`nic0`）承载：不打标的 LAN、VLAN 100 的 WAN。VPP 持有 LAN 网关，Linux 通过 TAP 提供 DHCP、DNS 和控制面服务。独立的管理口（`mgmt0`）始终由 Linux 持有。

## 渲染部署模块

新机器用 `deploy/install/vpp-router-install.sh` 安装，不需要下面的步骤。`deploy/` 下的模块是从一台单臂设备的实际部署整理出来的站点脚本，要用到其中某个模块时：

1. 将 `deploy/profiles/example.profile.json` 复制到仓库外，按设备配置填写 `replace`，包括接口名、PCI BDF、MAC、地址前缀、下一跳和业务端口。仓库中的值为合成示例。
2. 用 `deploy/install/stage-source.py OUTPUT --profile PROFILE` 渲染源码目录，再按模块自己的说明安装。

需要压测脚本时，可在渲染时传入 `--with-benchmarks`。旧压测脚本中的 SSH 账号、目标地址、接口名和报文参数也使用示例值。按实验环境填写私有 profile 后，再从输出目录运行压测。打包会跳过本地 profile、密钥、符号链接、构建产物和抓包文件。

## 模块

| 模块 | 目录 | 说明 |
|---|---|---|
| 防火墙 | `deploy/firewall` | VPP ACL 和 nftables |
| IPv6 | `deploy/ipv6`、`deploy/nat66` | PD、RA、NAT66 |
| IPsec | `deploy/ipsec` | strongSwan 控制面，VPP 数据面 |
| LAN 服务 | `deploy/lan-services`、`deploy/host-services` | DHCP、DNS、本机服务入口 |
| DNS 分流 | `deploy/dns-route-gate`、`deploy/dns-intercept` | 按域名把解析结果下发为路由 |
| 代理 | `deploy/fakeip`、`deploy/tproxy`、`deploy/wg-proxy`、`deploy/vps-bridge` | Fake-IP、TPROXY、WireGuard 出口。不含域名和服务规则 |
