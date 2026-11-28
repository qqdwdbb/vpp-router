# microSD 引导、eMMC 运行系统

2026-11-27 制作并读回校验一张 8 GB microSD，使用原内核 `6.1.57`。
2026-11-28 用户报告启动成功，随后只读检查确认卡上的启动标记已生效、系统继续使用
eMMC，VPP 相关服务正常。**尚未加入调频补丁，未验证最早阶段 U-Boot 的来源，
也未执行拔卡回退和用户上网路径的独立验收。** 制作与检查期间代理没有重启 R6S。
目标是由 microSD 提供引导程序、内核、DTB、initramfs，实际系统继续使用 eMMC 上的
rootfs 与 userdata overlay。不是把整个系统复制到 SD，也不是刷机卡。

镜像与说明位于本机 `/Users/lei/Downloads/r6s-emmc-boot-20261127/`。
[镜像布局、启动配置与实际读回验证](measurements/boot-only-sd-20261127)。

2026-11-28 后续按用户授权，已在 SD 添加并设为默认的补丁内核项，保留原内核项。
该项等待手动冷启动，详见[SD 内核优化测试准备](rk3588-dvfs-sd-test.md)。
Downloads 中原制作镜像仍是基线版本，不含本次补丁项。

## 2026-11-28 启动后的只读观察

[原始观察记录](measurements/boot-only-sd-20261127/boot-observed-20261128.json)：

- `/proc/cmdline` 含 `vpp_boot_source=sd-emmc-baseline`，确认卡上的引导项生效。
- 8 GB 卡显示为 `mmcblk0`，`VPPBOOT` 的 PARTUUID 与制作时一致；eMMC 为 `mmcblk2`。
- `/proc/fs/ext4` 中活动的 ext4 为 `mmcblk2p8`、`mmcblk2p9`；根仍是原 overlay，
  符合 eMMC rootfs 与 userdata 的设计。运行内核为原 `6.1.57 #27`。
- VPP router、system、monitor、egress gate、host services 均 active；LAN/WAN 队列
  均为 Adaptive RX。policy0 实际为 schedutil、1200000–1800000 kHz，检查没有改频率。

制作时 extlinux 中配置了 PARTUUID，但本次最终 `/proc/cmdline` 中显示的是
`root=/dev/mmcblk2p8 data=/dev/mmcblk2p9` 和 `storagemedia=emmc`。当前目标正确，
参数转换或改写的来源尚未核查，不能据此声称已验证 PARTUUID 从配置到最终命令行的
完整传递。启动标记也不能单独证明 BootROM 最先加载的是卡上的 U-Boot。

## 已完成的只读核对

- 板上仍运行原内核 `6.1.57`。
- `/` 为 overlay，lowerdir 为原 rootfs，upperdir/workdir 位于 userdata。
- 原 initramfs 的 `local_device_setup()` 支持 `PARTUUID=`，root 与 USERDATA
  均通过该函数解析，因此无需依赖插卡后可能变化的 mmcblk 编号。
- eMMC rootfs PARTUUID：`66330000-0000-4675-8000-276e00002617`。
- eMMC userdata PARTUUID：`b8530000-0000-471e-8000-1ff800001c58`。
- 最初未检测到卡；用户将卡接到 Mac 后，识别为 7988051968 字节 USB 可移动物理盘
  `/dev/disk4`。写入前重新核对设备属性、容量、连接路径和原 FAT 卷 UUID。

原内核引导项应保留必要原启动参数，并将 root/data 选择改为：

```text
root=PARTUUID=66330000-0000-4675-8000-276e00002617
rootfstype=ext4
rootflags=discard
rw
data=PARTUUID=b8530000-0000-471e-8000-1ff800001c58
```

这些参数已集成到卡上的 `extlinux/extlinux.conf`，不是直接可执行的刷卡命令。卡上 GPT 使用
独立 GUID，不克隆 eMMC 的 rootfs/userdata 分区标识，避免 UUID 解析冲突。

## 实际制作与检查

读取并解压了板上实际 U-Boot FIT 中的 U-Boot，确认版本为
`2017.09-g9abd042ed72-231221 #fa`，其环境确有 `boot_extlinux`、
`scan_dev_for_extlinux`，扫描顺序包含 `mmc1 mmc0`。判断不再仅依赖公开分支的配置。

保留该板原 Rockchip loader、U-Boot、DTBO 和 resource 的卡内副本，清空卡上的 misc，
不继承 recovery/update 请求。卡上不放 legacy `kernel`、`boot`、`rootfs` 或 `userdata`
分区，以便旧格式尝试失败后进入 distro/extlinux 路径。第 5 分区为独立 GUID 的
256 MiB FAT32 `VPPBOOT`，含原 Image、initramfs、live DTB 和启动配置；其默认引导项
附加 `vpp_boot_source=sd-emmc-baseline`。未使用 kexec 显示节点禁用 DTB。

镜像构建器为 [build_r6s_boot_card.py](../../deploy/boot/build_r6s_boot_card.py)，只生成新文件，
不打开物理盘。两个测试检查双 GPT CRC、分区边界、固件保护、misc 清空和拒绝未知布局。
实际 FAT 镜像通过 `fsck.vfat -n`；macOS 只读挂载后核对了全部引导文件和配置哈希。

macOS 通用管理员进程先后被拒绝读取 Downloads 和原始设备，均在写入前退出。
最终通过系统 `authopen` 对 `/dev/rdisk4` 单独授权，未更改全盘访问或其他隐私设置。
卸载卷后写入前 320 MiB 与磁盘末尾的备份 GPT，共两个区段；所有区段读回 SHA256
一致，随后安全弹出。没有对未分配区域做安全擦除。

## 介质分工与验证次序

| 项目 | 启动卡 | eMMC |
|---|---|---|
| 引导程序、启动配置 | 提供卡启动所需内容 | 原版本保留 |
| 内核、DTB、initramfs | 第一版使用原内核配套内容；后续单独放测试版本 | 原启动分区保留 |
| rootfs、userdata overlay | 不放系统根分区或自动刷写程序 | 继续挂载现有系统与数据 |
| `/lib/modules/<release>` | 可另行设计只读加载，但首版不引入新机制 | 首版复用原内核现有模块；换测试内核前补齐独立版本目录 |

本轮已完成卡的识别、镜像制作和写入；没有使用会自动写 eMMC 的 EFlasher 镜像。

第一次在维护窗口内从卡冷启动**原内核**，验证启动参数、实际挂载、模块和用户上网。
必须确认 rootfs 与 userdata 都来自 eMMC，而不是只检查内核版本或 SSH。
成功后才准备测试内核，核对 `uio_pci_generic`、`vhost_net` 和所有实际使用模块的
release/依赖覆盖，补丁测试也采用冷启动。

## 回退边界

失败时现场断电、拔掉卡，再上电，回到 eMMC 原引导路径。该流程需在第一次维护
窗口内确认，不能预先声称已经验证。它是人工回退，不是无人值守自动回退。
测试重启仍会中断网络，不安排自动多轮启动。

启动卡只隔离引导与内核。系统仍使用 eMMC，因此系统服务、应用和测试可能写入
原有配置与数据；拔卡不会撤销这些写入，也不能替代数据备份。

本轮仅写入 Mac 读卡器上的目标卡，没有修改板上配置、停止服务或重启板子。
