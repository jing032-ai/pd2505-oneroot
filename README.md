# PD2505 一步提权 · 源码包（3.28）

Android 17 / iQOO 15（V2505 / PD2505）临时 root 工具，
通过 CVE-2026-99491 在内核态获取临时 root，再从已安装的 KernelSU 系管理器里
取 ksud 与内核模块完成装载。**不写任何分区、不解 BL 锁，重启即失效。**

- 包名：`com.dsh.oneroot`
- 版本：3.29（versionCode 50）
- 源码地址：https://github.com/jing032-ai/pd2505-oneroot
- 适配内核：`6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k`
- 适配管理器：KernelSU / KernelSU-Next / SukiSU Nova / SukiSU Ultra / ReSukiSU / FinaSU

## 目录

```
app/                Android 工程（Java + assets 脚本）
  src/              MainActivity.java（全部界面与流程）
  assets/           exp、profile.json、one.sh、prepko.sh、finish.sh、ko-syms-*.txt
  build.sh          aapt2 + javac + d8 + apksigner 的构建脚本
  *.jar             Shizuku 客户端依赖（Apache-2.0）
exp-src/            本机 exp 的 C 源码（衍生自 FANXIAOCHAO，GPL-2.0）
upstream/           上游基线源码（woshigenm/CVE-2026-99491-FANXIAOCHAO, GPL-2.0）
exp-changes.diff    本机对上游的修改（POST 钩子、kprobe 扫描、模块遍历等）
LICENSE-GPL-2.0.txt 许可证全文
NOTICE.md           第三方组件与许可证清单
```

## 构建

**APK**（在 Linux，需 JDK 17、Android SDK Build-Tools、android.jar API 34）：

```sh
cd app
bash build.sh          # 产物 PD2505-one.apk
```

`build.sh` 里写死了本机路径（`/root/workspace/cve99491/sdkbt`、`sdkplat`、`/usr/lib/jvm/...`），
按自己的环境改一下前 8 行的变量即可。签名脚本默认找 `dsh-release.keystore`，
**本源码包不含任何签名密钥**，请用你自己的 key。

**exp**（Android NDK r29）：

```sh
cd upstream
make NDK=/path/to/android-ndk-r29 PROFILE=../app/assets/profile.json
```

或直接用 NDK clang 编译 `exp-src/*.c`：

```sh
$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android24-clang \
  -O2 -fPIE -pie -o exp exp-src/exp.c exp-src/ko_patch.c exp-src/ksu_boot.c exp-src/poc.c
```

## 关于 exp 与源码的对应关系

APK 内置的 `assets/exp` 为 556,704 字节；本目录 `exp-src/` 是它的源码，
工作区最近一次构建产物为 559,888 字节（构建参数/时间点不同）。
两者代码同源，若需逐字节复现，请按上面的命令用 NDK r29 重编。
本项目保留全部修改（见 `exp-changes.diff`），可据此重新生成等价二进制。

## 许可证

- 本项目的 App 代码与脚本：GPL-2.0-only（因包含 exp 衍生作品）
- `exp-src/` 衍生自 [woshigenm/CVE-2026-99491-FANXIAOCHAO](https://github.com/woshigenm/CVE-2026-99491-FANXIAOCHAO)（GPL-2.0-only）
- 其余第三方组件见 `NOTICE.md`

**分发本 APK 时必须同时提供本源码包**（GPL-2.0 §3），并保留本说明与许可证。

## 安全边界

- 只改运行时内核内存与 `/data/local/tmp`、`/data/adb`，不碰 `/dev/block`、`boot`、`vbmeta`
- 运行中会临时把 SELinux 置为 Permissive，收尾恢复 Enforcing
- 每次开机只有一次机会，成功率是概率性的；失败请重启后再试
- 仅供自有设备的系统研究与学习
