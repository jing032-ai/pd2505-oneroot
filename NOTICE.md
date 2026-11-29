# 第三方组件与许可证清单

本项目的 exp 与方案参考了以下公开项目。版权归各作者所有，遵循其各自许可证。

## 一、EXP / CVE-2026-99491 基线

| 项目 | 许可证 | 用途 |
|---|---|---|
| [woshigenm/CVE-2026-99491-FANXIAOCHAO](https://github.com/woshigenm/CVE-2026-99491-FANXIAOCHAO) | GPL-2.0 | 本机 kit 源码基线（exp / ksu_boot / ko_patch / oracle / profile） |
| [woshigenm/CVE-2026-99491](https://github.com/woshigenm/CVE-2026-99491) | GPL-2.0 | 5.15 原始 PoC |
| [ChaYeWuu/prague-CVE-2026-99491](https://github.com/ChaYeWuu/prague-CVE-2026-99491) | Apache-2.0 | 6.12.69 偏移与坑位交叉核对 |
| [Yunnijian/CVE-2026-99491](https://github.com/Yunnijian/CVE-2026-99491) | GPL-2.0 | 6.18 端口对照 |
| [ChaYeWuu/XRING-CVE-2026-99491](https://github.com/ChaYeWuu/XRING-CVE-2026-99491) | Apache-2.0 | 影子系统调用表方案（未采用） |
| [qq2770355800/ExtractKit-99491](https://github.com/qq2770355800/ExtractKit-99491) | GPL-2.0 | kallsyms / BTF → profile 思路 |
| [FatBrother1/hapt-99491](https://github.com/FatBrother1/hapt-99491) | GPL-2.0 | 现成 profiles 与插件形态 |
| [SecPhases/CVE-2026-98260-GhostKey](https://github.com/SecPhases/CVE-2026-98260-GhostKey) | 未标注 | 相邻 CVE 利用链结构 |

## 二、vivo 守卫与反 root

| 项目 | 许可证 | 用途 |
|---|---|---|
| [kailashrs/pd2454-kernelsu-runner](https://github.com/kailashrs/pd2454-kernelsu-runner) | 未标注 | 守卫拆除方法论 |
| [Romk-a/CVE-2026-43499-ghostlock-vivo-x100-ultra-root](https://github.com/Romk-a/CVE-2026-43499-ghostlock-vivo-x100-ultra-root) | Apache-2.0 | vr.ko 打标机制、bootstrap 绕过签名门 |
| [hmascs/KSuRoot](https://github.com/hmascs/KSuRoot) | Apache-2.0 | vr.ko 反 root 与 tag 偏移 |
| [DONGDERS/DirtyFalg-vr](https://github.com/DONGDERS/DirtyFalg-vr) | GPL-2.0 | sys_exit tracepoint 拆除 |
| [reaizuguo/vivo_iqoo_neo_9_root_research_on_CVE-2025-21479](https://github.com/reaizuguo/vivo_iqoo_neo_9_root_research_on_CVE-2025-21479) | MIT | euid 检测与规避 |
| [ddingning/vivo_x100ultra_root](https://github.com/ddingning/vivo_x100ultra_root) | GPL-3.0 | 内核模块门槛 / DEFEX |
| [Baka-SU/vivo-vr-patcher](https://github.com/Baka-SU/vivo-vr-patcher) | GPL-3.0 | vr.ko 移除可行性 |

## 三、KSU 移植与加载链路

| 项目 | 许可证 | 用途 |
|---|---|---|
| [tiann/KernelSU](https://github.com/tiann/KernelSU) | GPL-3.0 | 管理器 / LKM / ksud / su |
| [rifsxd/KernelSU-Next](https://github.com/rifsxd/KernelSU-Next) | GPL-3.0 | 管理器变体 |
| [SukiSU-Ultra/SukiSU-Ultra](https://github.com/SukiSU-Ultra/SukiSU-Ultra) | GPL-3.0 | 管理器与内嵌 LKM |
| [MahanYTT/UniRoot-Next](https://github.com/MahanYTT/UniRoot-Next) | 未标注 | late-load / 软重启 / 版本号定义 |
| [aoxzh/cve-2026-98260-vivo-x200-ultra-temproot](https://github.com/aoxzh/cve-2026-98260-vivo-x200-ultra-temproot) | MIT | ksud 三连 |
| [Yunnijian/KSU-Universal](https://github.com/Yunnijian/KSU-Universal) | GPL-3.0 | 通用 LKM |
| [kailashrs/KernelSU (pd2454-self-data)](https://github.com/kailashrs/KernelSU/tree/codex/pd2454-self-data) | GPL-3.0 | 免 .text 改写配置（备选未采用） |

## 四、索引 / 同族 / 反向排除

| 项目 | 许可证 |
|---|---|
| [fynks/awesome-temporary-root](https://github.com/fynks/awesome-temporary-root) | MIT |
| [kpgc10kai/Shark](https://github.com/kpgc10kai/Shark) | 未标注 |
| [longg66/cve-2025-21479_iqooneo7speed](https://github.com/longg66/cve-2025-21479_iqooneo7speed) | MIT |
| [ankitrawatgit/iQOO-Z9_5G-vivo-T3_5G-Root-GhostLock](https://github.com/ankitrawatgit/iQOO-Z9_5G-vivo-T3_5G-Root-GhostLock) | Apache-2.0 |
| [zenyxx-xd/RootMyVivo](https://github.com/zenyxx-xd/RootMyVivo) | 未标注 |
| [qq2070006042-create/yuehong-privilege-assistant](https://github.com/qq2070006042-create/yuehong-privilege-assistant) | MPL-2.0 |
| [NebuSec/CyberMeowfia](https://github.com/NebuSec/CyberMeowfia) | Apache-2.0 |

## 五、运行时与工具链

| 组件 | 许可证 | 用途 |
|---|---|---|
| [RikkaApps/Shizuku](https://github.com/RikkaApps/Shizuku) | Apache-2.0 | 权限与 shell 通道（`app/*.jar` 即其客户端库） |
| [Dr-TSNG/ZygiskNext](https://github.com/Dr-TSNG/ZygiskNext) | 未标注 | Zygisk 运行时依赖（用户自行安装） |
| [marin-m/vmlinux-to-elf](https://github.com/marin-m/vmlinux-to-elf) | GPL-3.0 | 从 boot.img 重建 vmlinux（仅开发期使用，未分发） |
| Android SDK Build-Tools（aapt2 / d8 / apksigner） | Apache-2.0 | 构建 |
| Android NDK / LLVM | Apache-2.0 with LLVM exceptions | 编译 exp |

## 六、GPL-2.0 义务

`exp-src/` 是 `woshigenm/CVE-2026-99491-FANXIAOCHAO` 的衍生作品（GPL-2.0-only）。
分发内置该二进制的 APK 时，必须同时提供完整对应源码（本包）并保留许可证与修改说明。
