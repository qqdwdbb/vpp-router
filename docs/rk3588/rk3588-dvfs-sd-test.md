# 共享电源轨补丁：SD 冷启动测试

2026-11-28，用户确认 SD 原内核引导成功后，授权测试此前的内核优化。
当前阶段：**用户手动冷启动后，已完成模块运行检查、同步切频、异步升频与 NAT 突发收包测试。**
[本轮结果与限制](rk3588-dvfs-sd-cold-results.md)：存在零缺包轮次，也有详细 tracing 下的缺包，
不能认定 408 MHz 下的突发丢包问题已解决。没有使用 kexec 或自动重启。

## 内核与引导

使用此前完成 CPUFreq 实机计数的同一补丁 Image：

- release：`6.1.57-rt16-dvfs-test`，`CONFIG_PREEMPT_RT=n`。
- SHA256：`059c766a5b584e8841259f3799e7f217e71add9fe07c264889affee38fe5b27b`。
- SD 文件：`/Image-6.1.57-rt16-dvfs-test`。
- 默认菜单项：`emmc-dvfs-test`；启动标记：`vpp_boot_source=sd-emmc-dvfs-patched`。
- initramfs 与 DTB 复用已验证基线卡的原文件，没有使用此前 kexec 的显示节点禁用 DTB，
  没有 `pci=nomsi`、`irqchip.gicv3_nolpi`、`systemd.mask` 或自动测试引导参数。

保留 `emmc-original` 菜单项、原 Image 与配置副本
`/extlinux/emmc-original-20261128.conf`。只修改 SD 的 FAT 分区，刷写后同步并卸载。
eMMC 原引导分区未修改，原内核 `/lib/modules/6.1.57` 未修改；eMMC 系统目录为
测试内核增加模块与测试记录。

测试项不是一次性自动回退机制。失败时由现场人员断电、拔掉 SD，再从 eMMC 启动；
不依赖测试 Linux 自动恢复。冷启动需要先正常关机，再断电上电，避免 kexec 的残留硬件状态。

## 补齐模块与预检查

headers 的 `.config` 不代表实际安装的全部模块。本次重新枚举 `/proc/modules`
及开机模块配置后，补齐四项，放在测试内核的 `updates/dvfs-sd` 中；
准备阶段没有装入原内核，本次冷启动后四项均已实际装载：

| 模块 | 来源 | 导入符号 CRC 核对数 |
|---|---|---:|
| `uio_pci_generic` | 测试内核同一源码 | 10 |
| `vhost_net` | 测试内核同一源码 | 88 |
| `r8125` | Realtek 源码镜像 `awesometic/realtek-r8125-dkms`，固定 `60c86586fbe22cea7ed660a629e2d1374cc26196`；版本 `9.016.01-NAPI-RSS` | 164 |
| `xt_FULLCONENAT` | `llccd/netfilter-full-cone-nat` 的 Linux 6.1 适配 [PR8](https://github.com/llccd/netfilter-full-cone-nat/pull/8)，固定 `0f213788aff74b0ae55a8689ea3ee18be64e798e` | 37 |

原始 FULLCONENAT 上游版本无法直接编译 Linux 6.1；采用项目现有适配提交，未自行修改
当前防火墙或连接跟踪行为。模块编译成功不等于其 FULLCONENAT 功能已经硬件验收。

四项使用与测试内核相同的配置、Module.symvers 和 GCC 12.5 工具链构建。所有导入
CRC 均匹配，无强制 vermagic 或二进制修改。随后对当前运行及开机配置涉及的 **69 项模块**
逐项验证目标 release、导入 CRC 和 `modprobe -n --show-depends`；全部通过。
`depmod -e -E` 无警告输出。冷启动后的装载与网络检查已完成，详见本轮结果；
这不等于所有模块功能均已完整验收。

补丁实际 C helper 的 15 个语义场景（一个测试入口）及调用计数分析器两项测试通过，
`git diff --check` 通过。

## 冷启动后执行的次序

1. 先只读确认 release、启动标记、regulator pair 符号、模块装载、VPP、网卡与独立客户端上网路径。
   不能仅凭 SSH 或服务 active 就认定网络恢复。
2. 确认网络正常后，再做小规模调用计数与同步切频延迟测试，随后逐步验证异步升频及
   目标 300 kpps 的受控突发；软件发包未保证轮内瞬时速率上限。没有把旧 kexec 数值当成本轮结果。
3. 测量前保存实际 governor/频率配置；结束恢复，清理 trace、临时电压 vote 和流量 fixture。
   不自动连续重启，也不先把低频实验配置写进持久管理配置。

准备记录在板上 `/var/lib/vpp-router/backups/pre-dvfs-sd-20261128/`，
构建记录在构建机 `/var/lib/vpp-kernel-sd-20261128/`。
[本地模块验证、SD 配置与准备结果](measurements/dvfs-sd-test-20261128)。未提交或推送。
