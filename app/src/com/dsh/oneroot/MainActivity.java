package com.dsh.oneroot;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.Html;
import android.text.TextUtils;
import android.text.method.LinkMovementMethod;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.TextPaint;
import android.text.style.ClickableSpan;
import android.text.style.StyleSpan;
import android.view.Gravity;
import android.view.View;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.Date;

import rikka.shizuku.Shizuku;

/**
 * PD2505 一步提权
 *
 * 流程：选管理器 → 自动取它自带的 ksud + 内核模块（uapi 对齐）→ 一键提权
 *      → 自动打开管理器验证。
 *
 * 只写 /data/local/tmp/oneroot 与 /data/adb；不碰任何分区。
 */
public class MainActivity extends Activity {
    private static final String DIR = "/data/local/tmp/oneroot";
    private static final String EXPECTED_REL =
            "6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k";
    private static final int REQ = 2001;

    private static final String[] KNOWN = {
            "com.rifsxd.ksunext", "me.weishu.kernelsu",
            "com.sukisu.nova", "com.sukisu.ultra",
            "com.resukisu.resukisu", "me.yuki.fina"
    };

    private final Handler ui = new Handler(Looper.getMainLooper());

    private TextView statusText, statusSub, roleValue, paramValue, uapiValue, moduleValue, logView, footer;
    private Button grantBtn, rootBtn;
    private Spinner mgrSpin;
    private final ArrayList<String> pkgs = new ArrayList<String>();
    private final ArrayList<String> labels = new ArrayList<String>();
    private boolean loaded = false;
    private boolean mismatch = false;
    private int kv = 0, ku = 0;
    private String pendingExport = null;
    private static final int REQ_EXPORT = 3001;

    @Override
    protected void onResume() {
        super.onResume();
        try {
            detectManagers();
            refreshRole();
            refreshShizuku();
            if (shizukuReady()) checkSupport();
            checkState();
        } catch (Throwable ignored) { }
    }

    /* 淡紫主题（Material 原生规范） */
    private static final int C_PRIMARY = 0xFF7C6BD6;
    private static final int C_PRIMARY_DARK = 0xFF5E4FA2;
    private static final int C_CONTAINER = 0xFFEDE7F6;
    private static final int C_ON_CONTAINER = 0xFF4A4458;
    private static final int C_BG = 0xFFF7F5FB;
    private static final int C_SURFACE = 0xFFFFFFFF;
    private static final int C_TEXT = 0xFF1C1B1F;
    private static final int C_TEXT2 = 0xFF49454F;
    private static final int C_OUTLINE = 0xFFE7E0EC;
    private static final int C_WARN = 0xFF8A5300;
    private static final int C_ERROR = 0xFFB3261E;
    private static final int C_OK = 0xFF386A20;

    private View statusDot;
    private TextView supportValue;
    private boolean supported = false;
    private boolean supportChecked = false;
    private String supportReason = "";
    private boolean paramDetail = false;
    private String pMode = "tracefs", pBack = "uhid", pSpray = "256", pSpread = "300", pCpu = "7";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        getWindow().setStatusBarColor(C_BG);
        getWindow().setNavigationBarColor(C_BG);
        try {
            int f = View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
            if (android.os.Build.VERSION.SDK_INT >= 26) f |= View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
            getWindow().getDecorView().setSystemUiVisibility(f);
        } catch (Throwable ignored) { }

        ScrollView page = new ScrollView(this);
        page.setBackgroundColor(C_BG);
        page.setFillViewport(true);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int p = dp(20);
        root.setPadding(p, dp(24), p, dp(28));
        page.addView(root);

        TextView title = new TextView(this);
        title.setText("PD2505 一步提权");
        title.setTextSize(24);
        title.setTextColor(C_TEXT);
        title.setTypeface(android.graphics.Typeface.create("sans-serif-medium",
                android.graphics.Typeface.NORMAL));
        root.addView(title);

        TextView sub = new TextView(this);
        sub.setText("同型号同内核 · 自动识别已装管理器 · 一趟跑完");
        sub.setTextSize(13);
        sub.setTextColor(C_TEXT2);
        sub.setPadding(0, dp(4), 0, dp(20));
        root.addView(sub);

        root.addView(cardStatus());
        root.addView(cardRole());
        root.addView(bigButton());
        root.addView(cardLog());

        footer = new TextView(this);
        footer.setTextSize(11);
        footer.setTextColor(0xFF79747E);
        footer.setLineSpacing(dp(2), 1f);
        footer.setPadding(dp(4), dp(12), dp(4), 0);
        root.addView(footer);

        android.content.SharedPreferences sp = getSharedPreferences("oneroot", MODE_PRIVATE);
        pMode = sp.getString("mode", "tracefs");
        pBack = sp.getString("back", "uhid");
        pSpray = sp.getString("spray", "256");
        pSpread = sp.getString("spread", "300");
        pCpu = sp.getString("cpu", "7");
        setContentView(page);

        Shizuku.addRequestPermissionResultListener(
                new Shizuku.OnRequestPermissionResultListener() {
                    public void onRequestPermissionResult(int requestCode, int grantResult) {
                        refreshShizuku();
                        checkSupport();
                        checkState();
                    }
                });

        loadPrevLog();
        detectManagers();
        refreshShizuku();
        ui.postDelayed(new Runnable() { public void run() { refreshShizuku(); } }, 1200);
        ui.postDelayed(new Runnable() { public void run() { checkSupport(); } }, 1500);
        ui.postDelayed(new Runnable() { public void run() { checkState(); } }, 1800);
    }

    /* ---------------- UI 组件（Material 淡紫） ---------------- */

    private LinearLayout card() {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        c.setPadding(dp(16), dp(16), dp(16), dp(16));
        GradientDrawable g = new GradientDrawable();
        g.setColor(C_SURFACE);
        g.setCornerRadius(dp(16));
        c.setBackground(g);
        c.setElevation(dp(1));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.bottomMargin = dp(12);
        c.setLayoutParams(lp);
        return c;
    }

    private View cardStatus() {
        LinearLayout c = card();
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);

        statusDot = new View(this);
        GradientDrawable dot = new GradientDrawable();
        dot.setShape(GradientDrawable.OVAL);
        dot.setColor(0xFF79747E);
        statusDot.setBackground(dot);
        LinearLayout.LayoutParams dlp = new LinearLayout.LayoutParams(dp(10), dp(10));
        dlp.rightMargin = dp(12);
        row.addView(statusDot, dlp);

        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        statusText = new TextView(this);
        statusText.setTextSize(16);
        statusText.setTextColor(C_TEXT);
        statusText.setTypeface(android.graphics.Typeface.create("sans-serif-medium",
                android.graphics.Typeface.NORMAL));
        col.addView(statusText);
        statusSub = new TextView(this);
        statusSub.setTextSize(12);
        statusSub.setTextColor(C_TEXT2);
        statusSub.setPadding(0, dp(2), 0, 0);
        col.addView(statusSub);
        row.addView(col, new LinearLayout.LayoutParams(0, -2, 1));

        grantBtn = new Button(this);
        grantBtn.setText("去授权");
        grantBtn.setAllCaps(false);
        grantBtn.setTextSize(13);
        grantBtn.setMinHeight(0);
        grantBtn.setMinimumHeight(0);
        grantBtn.setTextColor(C_ON_CONTAINER);
        grantBtn.setBackground(pill(C_CONTAINER));
        grantBtn.setElevation(0);
        grantBtn.setStateListAnimator(null);
        grantBtn.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { requestPermission(); }
        });
        row.addView(grantBtn);
        c.addView(row);
        return c;
    }

    private View cardRole() {
        LinearLayout c = card();
        c.addView(sectionLabel("管理器"));
        mgrSpin = new Spinner(this);
        c.addView(mgrSpin);

        c.addView(divider());
        c.addView(kvRow("适配档位", roleValue = value()));
        c.addView(divider());
        c.addView(kvRow("设备校验", supportValue = value()));
        supportValue.setText("检测中…");
        supportValue.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { checkSupport(); }
        });
        c.addView(divider());
        c.addView(kvRow("运行参数", paramValue = value()));
        updateParamText();
        paramValue.setPadding(dp(12), dp(4), 0, dp(4));
        paramValue.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                paramDetail = !paramDetail;
                updateParamText();
            }
        });
        paramValue.setOnLongClickListener(new View.OnLongClickListener() {
            public boolean onLongClick(View v) {
                showAdvDialog();
                return true;
            }
        });
        c.addView(divider());
        c.addView(kvRow("内核 uapi", uapiValue = value()));
        c.addView(divider());
        c.addView(kvRow("内核模块", moduleValue = value()));

        mgrSpin.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            public void onItemSelected(AdapterView<?> a, View v, int pos, long id) {
                try {
                    if (pos >= 0 && pos < pkgs.size())
                        getSharedPreferences("oneroot", MODE_PRIVATE).edit()
                                .putString("mgr", pkgs.get(pos)).apply();
                } catch (Throwable ignored) { }
                refreshRole();
                checkState();
            }
            public void onNothingSelected(AdapterView<?> a) { }
        });
        return c;
    }

    private View bigButton() {
        rootBtn = new Button(this);
        rootBtn.setText("一键提权");
        rootBtn.setAllCaps(false);
        rootBtn.setTextSize(16);
        rootBtn.setTypeface(android.graphics.Typeface.create("sans-serif-medium",
                android.graphics.Typeface.NORMAL));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, dp(52));
        lp.bottomMargin = dp(12);
        rootBtn.setLayoutParams(lp);
        mainStyle(true);
        rootBtn.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { onRootClick(); }
        });
        return rootBtn;
    }

    /** filled=true：主色实心；false：淡紫容器（禁用/需重启状态） */
    private void mainStyle(boolean filled) {
        int bg = filled ? C_PRIMARY : C_CONTAINER;
        GradientDrawable g = new GradientDrawable();
        g.setColor(bg);
        g.setCornerRadius(dp(26));
        int ripple = filled ? 0x33FFFFFF : 0x1F4A4458;
        rootBtn.setBackground(new android.graphics.drawable.RippleDrawable(
                android.content.res.ColorStateList.valueOf(ripple), g, null));
        rootBtn.setTextColor(filled ? 0xFFFFFFFF : C_ON_CONTAINER);
    }

    private View cardLog() {
        LinearLayout c = card();
        c.addView(sectionLabel("运行日志"));

        LinearLayout tools = new LinearLayout(this);
        tools.setOrientation(LinearLayout.HORIZONTAL);
        tools.setPadding(0, 0, 0, dp(8));

        tools.addView(tonalButton("导出日志", new Runnable() {
            public void run() { exportLogs(); }
        }), new LinearLayout.LayoutParams(0, -2, 1));
        tools.addView(tonalButton("清除日志", new Runnable() {
            public void run() { clearAllLogs(); }
        }), new LinearLayout.LayoutParams(0, -2, 1));
        tools.addView(tonalButton("关于", new Runnable() {
            public void run() { showAbout(); }
        }), new LinearLayout.LayoutParams(0, -2, 1));
        c.addView(tools);

        logView = new TextView(this);
        logView.setTextSize(11);
        logView.setTextColor(C_TEXT2);
        logView.setTextIsSelectable(true);
        logView.setLineSpacing(dp(2), 1f);
        logView.setPadding(0, dp(2), 0, 0);
        logView.setText("等待操作…");
        c.addView(logView);
        return c;
    }

    /* ---------------- 关于 / 开源信息 ---------------- */

    private void appendBold(SpannableStringBuilder sb, String text) {
        int st = sb.length();
        sb.append(text).append("\n");
        sb.setSpan(new StyleSpan(android.graphics.Typeface.BOLD), st, sb.length(),
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
    }

    private void appendLink(SpannableStringBuilder sb, final String label, final String url) {
        int st = sb.length();
        sb.append("· ").append(label).append("\n");
        sb.setSpan(new ClickableSpan() {
            public void onClick(View w) {
                try {
                    startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
                } catch (Throwable t) {
                    toast("无法打开链接：" + url);
                }
            }
            public void updateDrawState(TextPaint ds) {
                ds.setColor(C_PRIMARY);
                ds.setUnderlineText(true);
            }
        }, st, sb.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
    }

    private void showAbout() {
        String pkg = getPackageName();
        String ver = "?";
        long code = 0;
        String installed = "?";
        try {
            PackageInfo pi = getPackageManager().getPackageInfo(pkg, 0);
            ver = pi.versionName == null ? "?" : pi.versionName;
            code = android.os.Build.VERSION.SDK_INT >= 28 ? pi.getLongVersionCode() : pi.versionCode;
            installed = new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.CHINA)
                    .format(new Date(pi.lastUpdateTime));
        } catch (Throwable ignored) { }

        String signer = "未知";
        try {
            Signature[] sigs;
            if (android.os.Build.VERSION.SDK_INT >= 28) {
                PackageInfo pi = getPackageManager().getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES);
                sigs = pi.signingInfo == null ? null : pi.signingInfo.getApkContentsSigners();
            } else {
                sigs = getPackageManager().getPackageInfo(pkg, PackageManager.GET_SIGNATURES).signatures;
            }
            if (sigs != null && sigs.length > 0) {
                byte[] dig = MessageDigest.getInstance("SHA-256").digest(sigs[0].toByteArray());
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < dig.length; i++) {
                    sb.append(String.format("%02x", dig[i]));
                    if (i == 7) break;
                }
                signer = sb + "…";
            }
        } catch (Throwable ignored) { }

        SpannableStringBuilder sb = new SpannableStringBuilder();
        appendBold(sb, "PD2505 一步提权");
        sb.append("包名：").append(pkg).append("\n");
        sb.append("版本：").append(ver).append(" (versionCode ").append(String.valueOf(code)).append(")\n");
        sb.append("安装/更新时间：").append(installed).append("（每次安装或更新由系统自动记录）\n");
        sb.append("签名 SHA-256：").append(signer).append("\n");
        sb.append("设备：").append(android.os.Build.MODEL).append("\n");
        sb.append("当前内核：").append(System.getProperty("os.version", "?")).append("\n");
        sb.append("适配内核：6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k\n\n");

        appendBold(sb, "适用与说明");
        sb.append("· 仅适用于 iQOO 15（V2505 / PD2505）且内核版本逐字匹配的机型\n");
        sb.append("· 临时 root：只改运行时内核内存，不写任何分区、不动 BL，重启即失效\n");
        sb.append("· 每次开机只有一次机会，提权的成功率是概率性的，失败请重启后再试\n");
        sb.append("· 运行中会临时关闭 SELinux，收尾自动恢复 Enforcing\n");
        sb.append("· ksud 与内核模块均取自本机已安装的管理器 APK，不联网下载\n");
        sb.append("· 已适配管理器：KernelSU / KernelSU-Next / SukiSU Nova / SukiSU Ultra / ReSukiSU / FinaSU\n\n");

        appendBold(sb, "开源项目与致谢");
        sb.append("本项目基于以下公开项目的思路与代码实现，版权归各作者，遵循其各自许可证：\n");
        sb.append("【EXP / CVE-2026-99491 基线】\n");
        appendLink(sb, "CVE-2026-99491-FANXIAOCHAO（GPL-2.0）本机 kit 源码基线：exp / ksu_boot / ko_patch",
                "https://github.com/woshigenm/CVE-2026-99491-FANXIAOCHAO");
        appendLink(sb, "CVE-2026-99491（GPL-2.0）5.15 原始 PoC：六步链与 AVC 决策点",
                "https://github.com/woshigenm/CVE-2026-99491");
        appendLink(sb, "prague-CVE-2026-99491（Apache-2.0）6.12.69 EXP + HANDOFF：偏移与坑位交叉核对",
                "https://github.com/ChaYeWuu/prague-CVE-2026-99491");
        appendLink(sb, "CVE-2026-99491（GPL-2.0）6.18 端口：selinux_state 直写对照",
                "https://github.com/Yunnijian/CVE-2026-99491");
        appendLink(sb, "XRING-CVE-2026-99491（Apache-2.0）影子系统调用表方案（未采用）",
                "https://github.com/ChaYeWuu/XRING-CVE-2026-99491");
        appendLink(sb, "ExtractKit-99491（GPL-2.0）kallsyms / BTF 解析生成 profile 的思路",
                "https://github.com/qq2770355800/ExtractKit-99491");
        appendLink(sb, "hapt-99491（GPL-2.0）48 份现成 profiles 与插件形态",
                "https://github.com/FatBrother1/hapt-99491");
        appendLink(sb, "CVE-2026-98260-GhostKey（未标注）相邻 CVE 的利用链结构",
                "https://github.com/SecPhases/CVE-2026-98260-GhostKey");

        sb.append("【vivo 守卫与反 root】\n");
        appendLink(sb, "pd2454-kernelsu-runner（未标注）守卫拆除方法论：.bss 定位 / pre_handler / notifier",
                "https://github.com/kailashrs/pd2454-kernelsu-runner");
        appendLink(sb, "ghostlock-vivo-x100-ultra-root（Apache-2.0）vr.ko 打标机制与 bootstrap 绕过签名门",
                "https://github.com/Romk-a/CVE-2026-43499-ghostlock-vivo-x100-ultra-root");
        appendLink(sb, "KSuRoot（Apache-2.0）蓝厂 vr.ko 反 root 与 6.12 tag 偏移",
                "https://github.com/hmascs/KSuRoot");
        appendLink(sb, "DirtyFalg-vr（GPL-2.0）__tracepoint_sys_exit->funcs 拆除",
                "https://github.com/DONGDERS/DirtyFalg-vr");
        appendLink(sb, "vivo_iqoo_neo_9_root_research（MIT）vr.ko 的 euid 检测与规避",
                "https://github.com/reaizuguo/vivo_iqoo_neo_9_root_research_on_CVE-2025-21479");
        appendLink(sb, "vivo_x100ultra_root（GPL-3.0）vivo 内核模块三道门槛 / DEFEX 防护栈",
                "https://github.com/ddingning/vivo_x100ultra_root");
        appendLink(sb, "vivo-vr-patcher（GPL-3.0）vr.ko 从 vendor_boot 移除的可行性",
                "https://github.com/Baka-SU/vivo-vr-patcher");

        sb.append("【KSU 移植与加载链路】\n");
        appendLink(sb, "KernelSU（GPL-3.0）管理器 APK / LKM / ksud / su",
                "https://github.com/tiann/KernelSU");
        appendLink(sb, "KernelSU-Next（GPL-3.0）管理器变体",
                "https://github.com/rifsxd/KernelSU-Next");
        appendLink(sb, "SukiSU / SukiSU Nova（GPL-3.0）管理器与内嵌 LKM",
                "https://github.com/SukiSU-Ultra/SukiSU-Ultra");
        appendLink(sb, "UniRoot-Next（未标注）late-load 下 Zygisk 不生效、软重启与版本号定义",
                "https://github.com/MahanYTT/UniRoot-Next");
        appendLink(sb, "x200-ultra-temproot（MIT）ksud post-fs-data / services / 重启 zygote 三连",
                "https://github.com/aoxzh/cve-2026-98260-vivo-x200-ultra-temproot");
        appendLink(sb, "KSU-Universal（GPL-3.0）android16-6.12 通用 LKM 与通用 loader",
                "https://github.com/Yunnijian/KSU-Universal");
        appendLink(sb, "KernelSU pd2454-self-data（GPL-3.0）免 .text 改写的 KSU 编译配置（备选未采用）",
                "https://github.com/kailashrs/KernelSU/tree/codex/pd2454-self-data");

        sb.append("【索引 / 同族机型 / 反向排除】\n");
        appendLink(sb, "awesome-temporary-root（MIT）临时 root 全景索引与 vivo 专页",
                "https://github.com/fynks/awesome-temporary-root");
        appendLink(sb, "Shark（未标注）6.12.58 链与多管理器热切换",
                "https://github.com/kpgc10kai/Shark");
        appendLink(sb, "cve-2025-21479_iqooneo7speed（MIT）late-load 持久化记录",
                "https://github.com/longg66/cve-2025-21479_iqooneo7speed");
        appendLink(sb, "iQOO-Z9_5G-Root-GhostLock（Apache-2.0）GhostLock App 化参考",
                "https://github.com/ankitrawatgit/iQOO-Z9_5G-vivo-T3_5G-Root-GhostLock");
        appendLink(sb, "RootMyVivo（未标注）catalog 交叉核对（无 PD2505）",
                "https://github.com/zenyxx-xd/RootMyVivo");
        appendLink(sb, "yuehong-privilege-assistant（MPL-2.0）用户态 su 路线反向排除",
                "https://github.com/qq2070006042-create/yuehong-privilege-assistant");
        appendLink(sb, "CyberMeowfia（Apache-2.0）CVE-2026-43499 用户态 su 参考实现",
                "https://github.com/NebuSec/CyberMeowfia");

        sb.append("【运行时依赖与工具链】\n");
        appendLink(sb, "Shizuku（Apache-2.0）管理者权限与 shell 通道，本 App 运行必需",
                "https://github.com/RikkaApps/Shizuku");
        appendLink(sb, "ZygiskNext（未标注）Zygisk 运行时依赖",
                "https://github.com/Dr-TSNG/ZygiskNext/wiki");
        appendLink(sb, "vmlinux-to-elf（工具）从 boot.img 重建 vmlinux 与符号",
                "https://github.com/marin-m/vmlinux-to-elf");
        sb.append("· Android SDK Build-Tools（aapt2 / d8 / apksigner，Apache-2.0）与 Android NDK / LLVM（Apache-2.0 with LLVM exceptions）：构建工具链\n");

        appendBold(sb, "源码");
        sb.append("本 APK 对应的完整源码（GPL-2.0）公开在 GitHub，含 App 工程、exp 源码与上游基线：\n");
        appendLink(sb, "github.com/jing032-ai/pd2505-oneroot",
                "https://github.com/jing032-ai/pd2505-oneroot");
        sb.append("\n");

        appendBold(sb, "许可证声明");
        sb.append("上游 woshigenm/CVE-2026-99491-FANXIAOCHAO 为 GPL-2.0-only。\n");
        sb.append("本 App 内置的 exp / ko_patch / ksu_boot 属其衍生作品，再分发本 APK 时须保持 GPL-2.0-only，");
        sb.append("并向接收者提供对应源码（含本项目的修改）。\n\n");

        appendBold(sb, "免责");
        sb.append("仅供自有设备的系统研究与学习，请勿用于未经授权的设备。\n");
        sb.append("使用本工具造成的死机、重启、数据丢失或保修问题由使用者自行承担。\n");

        TextView tv = new TextView(this);
        tv.setText(sb);
        tv.setTextSize(13);
        tv.setTextColor(C_TEXT);
        tv.setLineSpacing(dp(3), 1f);
        tv.setMovementMethod(LinkMovementMethod.getInstance());
        tv.setLinksClickable(true);
        int pad = dp(16);
        tv.setPadding(pad, dp(4), pad, dp(4));

        ScrollView sv = new ScrollView(this);
        sv.addView(tv);

        AlertDialog abDlg = new AlertDialog.Builder(this)
                .setTitle("关于 / 开源信息")
                .setView(sv)
                .setPositiveButton("关闭", null)
                .create();
        abDlg.show();
        styleDialog(abDlg);
    }

    /* ---------------- 统一的二级界面（弹窗）样式 ---------------- */

    private void styleDialog(AlertDialog d) {
        try {
            int id = getResources().getIdentifier("alertTitle", "id", "android");
            TextView t = d.findViewById(id);
            if (t != null) {
                t.setTextColor(C_TEXT);
                t.setTextSize(18);
                t.setTypeface(null, android.graphics.Typeface.BOLD);
                t.setPadding(dp(20), dp(18), dp(20), dp(4));
            }
        } catch (Throwable ignored) { }
        Button p = d.getButton(AlertDialog.BUTTON_POSITIVE);
        if (p != null) {
            p.setAllCaps(false);
            p.setTextSize(14);
            p.setTextColor(C_PRIMARY);
        }
        Button n = d.getButton(AlertDialog.BUTTON_NEGATIVE);
        if (n != null) {
            n.setAllCaps(false);
            n.setTextSize(14);
            n.setTextColor(C_TEXT2);
        }
        try {
            android.view.Window w = d.getWindow();
            if (w != null) {
                GradientDrawable g = new GradientDrawable();
                g.setColor(0xFFFFFFFF);
                g.setCornerRadius(dp(24));
                w.setBackgroundDrawable(g);
            }
        } catch (Throwable ignored) { }
    }

    /** 统一的胶囊按钮背景：所有按钮共用同一个圆角与按压色 */
    private android.graphics.drawable.Drawable pill(int color) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(color);
        g.setCornerRadius(dp(26));
        return new android.graphics.drawable.RippleDrawable(
                android.content.res.ColorStateList.valueOf(0x1F4A4458), g, null);
    }

    private Button tonalButton(String text, final Runnable r) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setTextSize(13);
        b.setTextColor(C_ON_CONTAINER);
        b.setBackground(pill(C_CONTAINER));
        b.setElevation(0);
        b.setStateListAnimator(null);
        b.setShadowLayer(0, 0, 0, 0);
        b.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { r.run(); }
        });
        return b;
    }

    private TextView sectionLabel(String s) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(12);
        t.setTextColor(C_TEXT2);
        t.setPadding(0, 0, 0, dp(6));
        return t;
    }

    private TextView value() {
        TextView t = new TextView(this);
        t.setTextSize(14);
        t.setTextColor(C_TEXT);
        t.setGravity(Gravity.END);
        t.setText("—");
        return t;
    }

    private LinearLayout kvRow(String k, TextView v) {
        LinearLayout r = new LinearLayout(this);
        r.setOrientation(LinearLayout.HORIZONTAL);
        r.setGravity(Gravity.CENTER_VERTICAL);
        r.setPadding(0, dp(10), 0, dp(10));
        TextView kk = new TextView(this);
        kk.setText(k);
        kk.setTextSize(14);
        kk.setTextColor(C_TEXT);
        r.addView(kk, new LinearLayout.LayoutParams(0, -2, 1));
        r.addView(v);
        return r;
    }

    private View divider() {
        View d = new View(this);
        d.setBackgroundColor(C_OUTLINE);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, dp(1));
        lp.leftMargin = dp(2);
        d.setLayoutParams(lp);
        return d;
    }

    private int dp(int v) {
        return (int) (v * getResources().getDisplayMetrics().density);
    }

    /* ---------------- 管理器 ---------------- */

    private void detectManagers() {
        pkgs.clear();
        labels.clear();
        LinkedHashSet<String> installed = new LinkedHashSet<String>();
        try {
            for (PackageInfo pi : getPackageManager().getInstalledPackages(0)) {
                installed.add(pi.packageName);
            }
        } catch (Throwable ignored) { }
        for (String k : KNOWN) {
            if (installed.contains(k)) {
                int v = versionCode(k);
                String vn = versionName(k);
                pkgs.add(k);
                labels.add(nameOf(k) + "  ·  " + (vn.length() > 0 ? vn : String.valueOf(v)));
            }
        }
        if (pkgs.isEmpty()) {
            pkgs.add("com.rifsxd.ksunext");
            labels.add("未发现管理器（请先安装）");
        }
        ArrayAdapter<String> a = new ArrayAdapter<String>(this,
                android.R.layout.simple_spinner_dropdown_item, labels);
        mgrSpin.setAdapter(a);
        String saved = getSharedPreferences("oneroot", MODE_PRIVATE)
                .getString("mgr", null);
        int def = saved != null ? pkgs.indexOf(saved) : -1;
        if (def < 0) def = pkgs.indexOf("com.rifsxd.ksunext");
        if (def < 0) def = 0;
        mgrSpin.setSelection(def);
    }

    private String nameOf(String p) {
        if ("com.rifsxd.ksunext".equals(p)) return "KernelSU-Next";
        if ("me.weishu.kernelsu".equals(p)) return "官方 KernelSU";
        if ("com.sukisu.nova".equals(p)) return "SukiSU Nova";
        if ("com.sukisu.ultra".equals(p)) return "SukiSU Ultra";
        if ("com.resukisu.resukisu".equals(p)) return "ReSukiSU";
        if ("me.yuki.fina".equals(p)) return "FinaSU";
        return p;
    }

    private int versionCode(String pkg) {
        try {
            return getPackageManager().getPackageInfo(pkg, 0).versionCode;
        } catch (Throwable t) {
            return -1;
        }
    }

    private String versionName(String pkg) {
        try {
            String s = getPackageManager().getPackageInfo(pkg, 0).versionName;
            return s == null ? "" : s;
        } catch (Throwable t) {
            return "";
        }
    }

    private String mgr() {
        try {
            Object o = mgrSpin.getSelectedItem();
            int i = mgrSpin.getSelectedItemPosition();
            if (i >= 0 && i < pkgs.size()) return pkgs.get(i);
        } catch (Throwable ignored) { }
        return "com.rifsxd.ksunext";
    }

    private void refreshRole() {
        String m = mgr();
        int v = versionCode(m);
        // 版本以实际安装为准，这里只给短标注，避免换行
        roleValue.setText(v > 0 ? "自带 ksud + 模块" : "未检测到管理器");
    }

    /* ---------------- Shizuku ---------------- */

    private void refreshShizuku() {
        boolean ok = false;
        try {
            ok = Shizuku.pingBinder()
                    && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable ignored) { }
        if (statusDot != null) {
            GradientDrawable d = new GradientDrawable();
            d.setShape(GradientDrawable.OVAL);
            d.setColor(ok ? C_OK : 0xFF79747E);
            statusDot.setBackground(d);
        }
        if (ok) {
            statusText.setText("Shizuku 已授权");
            statusSub.setText("uid=" + Shizuku.getUid() + " · 可以开始");
            grantBtn.setVisibility(View.GONE);
        } else {
            statusText.setText("Shizuku 待授权");
            statusSub.setText(Shizuku.pingBinder()
                    ? "在弹窗里授权后就能开始"
                    : "请先启动 Shizuku 服务");
            grantBtn.setVisibility(View.VISIBLE);
        }
    }

    private void requestPermission() {
        try {
            if (!Shizuku.pingBinder()) {
                toast("Shizuku 未运行");
                return;
            }
            if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
                refreshShizuku();
                return;
            }
            Shizuku.requestPermission(REQ);
        } catch (Throwable t) {
            toast("请求失败：" + t);
        }
    }

    /* ---------------- 状态检查 ---------------- */

    private void updateParamText() {
        if (paramDetail) {
            paramValue.setText(pMode + " · " + pBack + " · " + pSpray + "/" + pSpread + "/" + pCpu);
        } else {
            paramValue.setText(pMode);
        }
    }

    private Spinner pickerRow(LinearLayout box, String title, String[] values, String cur) {
        LinearLayout r = new LinearLayout(this);
        r.setOrientation(LinearLayout.HORIZONTAL);
        r.setGravity(Gravity.CENTER_VERTICAL);
        r.setPadding(0, dp(6), 0, dp(6));
        TextView l = new TextView(this);
        l.setText(title);
        l.setTextSize(14);
        l.setTextColor(C_TEXT);
        r.addView(l, new LinearLayout.LayoutParams(0, -2, 1));
        Spinner sp = new Spinner(this);
        ArrayAdapter<String> a = new ArrayAdapter<String>(this,
                android.R.layout.simple_spinner_dropdown_item, values);
        sp.setAdapter(a);
        for (int i = 0; i < values.length; i++) {
            if (values[i].equals(cur)) { sp.setSelection(i); break; }
        }
        r.addView(sp);
        box.addView(r);
        return sp;
    }

    private void showAdvDialog() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20), dp(8), dp(20), dp(8));
        final Spinner m = pickerRow(box, "模式", new String[]{"tracefs", "real_cred", "no-tracefs"}, pMode);
        final Spinner b = pickerRow(box, "喷射后端", new String[]{"uhid", "xattr", "skb"}, pBack);
        final Spinner s = pickerRow(box, "spray", new String[]{"256", "512", "1024", "2048", "4096"}, pSpray);
        final Spinner d = pickerRow(box, "spread", new String[]{"100", "300", "600"}, pSpread);
        final Spinner c = pickerRow(box, "cpu", new String[]{"0", "4", "7"}, pCpu);
        AlertDialog advDlg = new AlertDialog.Builder(this)
                .setTitle("高级参数")
                .setView(box)
                .setPositiveButton("保存", new android.content.DialogInterface.OnClickListener() {
                    public void onClick(android.content.DialogInterface di, int w) {
                        pMode = (String) m.getSelectedItem();
                        pBack = (String) b.getSelectedItem();
                        pSpray = (String) s.getSelectedItem();
                        pSpread = (String) d.getSelectedItem();
                        pCpu = (String) c.getSelectedItem();
                        getSharedPreferences("oneroot", MODE_PRIVATE).edit()
                                .putString("mode", pMode).putString("back", pBack)
                                .putString("spray", pSpray).putString("spread", pSpread)
                                .putString("cpu", pCpu).apply();
                        updateParamText();
                        toast("参数已保存");
                    }
                })
                .setNegativeButton("取消", null)
                .create();
        advDlg.show();
        styleDialog(advDlg);
    }

    private void checkSupport() {
        if (!shizukuReady()) {
            supportChecked = false;
            supportValue.setText("等待 Shizuku…");
            applySupport();
            return;
        }
        exec("getprop ro.product.model; getprop ro.product.device; uname -r", new Callback() {
            public void onDone(String out) {
                java.util.ArrayList<String> ls = new java.util.ArrayList<String>();
                for (String l : out.split("\n")) {
                    String t = l.trim();
                    if (t.length() > 0 && !t.startsWith("[")) ls.add(t);
                }
                String model = ls.size() > 0 ? ls.get(0) : "";
                String device = ls.size() > 1 ? ls.get(1) : "";
                String rel = ls.size() > 0 ? ls.get(ls.size() - 1) : "";
                String mUp = model.toUpperCase();
                String dUp = device.toUpperCase();
                // 只认前缀：V2505* / PD2505* —— 尾字母是版本/内存变体（如 V2505A），不写死
                boolean modelOk = mUp.startsWith("V2505") || dUp.startsWith("PD2505")
                        || mUp.contains("IQOO 15") || dUp.contains("IQOO 15");
                boolean kernelOk = rel.equals(EXPECTED_REL);
                supported = modelOk && kernelOk;
                supportChecked = true;
                if (!modelOk) supportReason = "设备不是 iQOO 15";
                else if (!kernelOk) supportReason = "内核版本不匹配";
                else supportReason = "";
                supportValue.setText(supported ? "iQOO 15 · 内核匹配"
                        : "不支持 · " + supportReason);
                applySupport();
                checkState();
            }
        });
    }

    private void disabledStyle() {
        GradientDrawable g = new GradientDrawable();
        g.setColor(0xFFE7E0EC);
        g.setCornerRadius(dp(26));
        rootBtn.setBackground(new android.graphics.drawable.RippleDrawable(
                android.content.res.ColorStateList.valueOf(0x00000000), g, null));
        rootBtn.setTextColor(0xFF9A94A6);
    }

    private void applySupport() {
        if (!supportChecked) {
            rootBtn.setEnabled(false);
            disabledStyle();
            rootBtn.setText("正在校验设备…");
            return;
        }
        if (!supported) {
            rootBtn.setEnabled(false);
            disabledStyle();
            rootBtn.setText("设备 / 内核不支持");
            return;
        }
        rootBtn.setEnabled(true);
    }

    private void checkState() {
        exec("D=" + DIR + "; "
                + "if grep -qE '^(kernelsu|dshtestx) ' /proc/modules 2>/dev/null; then "
                + "  if /system/bin/su -c id 2>/dev/null | grep -q uid=0; then "
                + "    echo 'ST=LOADED'; "
                + "    /system/bin/su -c '/data/adb/ksud debug info' 2>/dev/null | head -12; "
                + "  else echo 'ST=PARTIAL'; fi; "
                + "elif [ -f $D/PARKED ] && grep -qa \"$(cat /proc/sys/kernel/random/boot_id)\" $D/PARKED 2>/dev/null; then "
                + "  echo 'ST=PARKED'; "
                + "else echo 'ST=UNLOADED'; fi; "
                + "echo \"MGR=$(cat $D/mgr 2>/dev/null)\"; "
                + "uname -r", new Callback() {
            public void onDone(String out) {
                if (!supportChecked && shizukuReady()) checkSupport();
                boolean l = out.contains("ST=LOADED");
                boolean partial = out.contains("ST=PARTIAL");
                boolean parked = out.contains("ST=PARKED");
                loaded = l;
                int v = num(out, "version:");
                int u = num(out, "uapi_version:");
                kv = v;
                ku = u;
                final int mv = versionCode(mgr());
                mismatch = l && mv > 0 && v > 0 && v != mv;
                if (l) {
                    try {
                        int mi = out.indexOf("MGR=");
                        if (mi >= 0) {
                            String mm = out.substring(mi + 4).split("\\s")[0].trim();
                            int idx = pkgs.indexOf(mm);
                            if (idx >= 0 && idx != mgrSpin.getSelectedItemPosition())
                                mgrSpin.setSelection(idx);
                        }
                    } catch (Throwable ignored) { }
                    String tag = mismatch ? ("已加载 " + v + "/uapi" + u + "（管理器 " + mv + "）")
                                          : ("已加载 · " + v + "/uapi" + u);
                    moduleValue.setText(tag);
                    uapiValue.setText(String.valueOf(u));
                    if (mismatch) {
                        rootBtn.setText("模块 " + v + " ≠ 管理器 " + mv + " · 重启后重提");
                        mainStyle(false);
                    } else {
                        rootBtn.setText("已提权 · 打开管理器");
                        mainStyle(true);
                    }
                } else if (parked) {
                    moduleValue.setText("本 boot 已打过（未成功）");
                    uapiValue.setText("—");
                    rootBtn.setText("需重启后重试");
                    mainStyle(false);
                } else if (partial) {
                    moduleValue.setText("已加载但 su 不通");
                    uapiValue.setText("—");
                    rootBtn.setText("需重启后重提");
                    mainStyle(false);
                } else {
                    moduleValue.setText("未加载");
                    uapiValue.setText("—");
                    rootBtn.setText("一键提权");
                    mainStyle(true);
                }
                rootBtn.setEnabled(true);
                if (!out.contains("[执行失败]")) refreshShizuku();
                String rel = lastLine(out);
                footer.setText("设备 iQOO 15 · 内核 " + rel
                        + "\n每次开机只能打一次；失败请重启后再试。");
            }
        });
    }

    private int num(String s, String key) {
        for (String l : s.split("\n")) {
            String t = l.trim();
            if (t.startsWith(key)) {
                String v = t.substring(key.length()).trim();
                try { return Integer.parseInt(v); } catch (Throwable ignored) { return 0; }
            }
        }
        return 0;
    }

    private String lastLine(String s) {
        String[] ls = s.split("\n");
        for (int i = ls.length - 1; i >= 0; i--) {
            String t = ls[i].trim();
            if (t.length() > 4 && !t.contains(" ")) return t;
        }
        return "?";
    }

    /* ---------------- 主流程 ---------------- */

    private void onRootClick() {
        if (!supported) {
            toast(supportChecked ? ("不允许提权：" + supportReason) : "正在校验设备…");
            return;
        }
        if (!loaded && rootBtn.getText().toString().contains("需重启")) {
            askReboot();
            return;
        }
        if (loaded && mismatch) {
            askReboot();
            return;
        }
        if (loaded) {
            if (AUTO_OPEN_MANAGER) openManager();
            return;
        }
        try {
            if (!Shizuku.pingBinder()
                    || Shizuku.checkSelfPermission() != PackageManager.PERMISSION_GRANTED) {
                toast("先授权 Shizuku");
                return;
            }
        } catch (Throwable t) {
            toast("Shizuku 不可用");
            return;
        }
        rootBtn.setEnabled(false);
        rootBtn.setText("提权中…");
        clearLog();
        logView.setText("部署 kit …\n");
        final String m = mgr();
        deploy(new Callback() {
            public void onDone(String deployOut) {
                saveLog(deployOut);
                appendLog(deployOut + "\n开始提权（管理器 " + m + "）…\n");
                exec("MGR=" + m
                        + " MODE=" + pMode + " SPRAY_BACK=" + pBack
                        + " SPRAY=" + pSpray + " SPREAD=" + pSpread + " CPU=" + pCpu
                        + " /system/bin/sh " + DIR + "/one.sh", new Callback() {
                    public void onDone(String out) {
                        saveLog("\n=== run " + System.currentTimeMillis() + " mgr=" + m + " ===\n" + out);
                        appendLog(out);
                        rootBtn.setEnabled(true);
                        if (out.contains("RESULT=OK")) {
                            rootBtn.setText("已提权 · 打开管理器");
                            mainStyle(true);
                            loaded = true;
                            if (out.contains("SU=none")) {
                                appendLog("\n[提示] 模块已进内核，但 /system/bin/su 还没出来；"
                                        + "先去管理器里看状态，必要时重启后用闸门工具的 ② 再补一次。\n");
                            }
                            toast(out.contains("SU=none") ? "模块已加载（su 待补）" : "提权成功");
                            if (AUTO_OPEN_MANAGER) {
                                if (OPEN_DELAY_MS > 0)
                                    appendLog("\n[提示] " + (OPEN_DELAY_MS / 1000)
                                            + " 秒后自动打开管理器（避开收尾窗口）\n");
                                new Handler(Looper.getMainLooper()).postDelayed(new Runnable() {
                                    public void run() { openManager(); }
                                }, OPEN_DELAY_MS);
                            }
                        } else if (out.contains("RESULT=NEED_REBOOT")) {
                            rootBtn.setText("一键提权");
                            moduleValue.setText("本 boot 已打过");
                            toast("本开机已打过，重启后再试");
                        } else {
                            rootBtn.setText("一键提权");
                            appendLog("\n[提示] 这次是概率性失败（oracle 没抢到槽），"
                                    + "重启手机后再点一次；约 30% 成功率。\n");
                            toast("提权失败：重启后再试");
                        }
                        checkState();
                    }
                });
            }
        });
    }

    private void askReboot() {
        AlertDialog rbDlg = new AlertDialog.Builder(this)
                .setTitle("需要重启")
                .setMessage("当前内核模块版本与所选管理器不一致。\n"
                        + "重启手机后，再点一次「一键提权」即可装成管理器自带模块。")
                .setPositiveButton("重启手机", new android.content.DialogInterface.OnClickListener() {
                    public void onClick(android.content.DialogInterface d, int w) {
                        exec("su -c reboot", new Callback() {
                            public void onDone(String out) { toast("正在重启…"); }
                        });
                    }
                })
                .setNegativeButton("取消", null)
                .create();
        rbDlg.show();
        styleDialog(rbDlg);
    }

    // 提权成功后延迟打开管理器：立刻打开会撞上收尾窗口，可能触发内核崩溃
    private static final boolean AUTO_OPEN_MANAGER = true;
    private static final long OPEN_DELAY_MS = 0L;

    private void openManager() {
        final String m = mgr();
        exec("A=$(cmd package resolve-activity --brief -c android.intent.category.LAUNCHER "
                + m + " 2>/dev/null | tail -1); "
                + "[ -n \"$A\" ] && am start -n \"$A\" 2>&1 || echo OPEN_FAIL", new Callback() {
            public void onDone(String out) {
                toast(out.contains("OPEN_FAIL") ? "请手动打开管理器" : "已打开管理器");
            }
        });
    }

    private void deploy(final Callback cb) {
        new Thread(new Runnable() {
            public void run() {
                final StringBuilder sb = new StringBuilder();
                try {
                    File kit = new File(getExternalFilesDir(null), "kit");
                    if (!kit.exists()) kit.mkdirs();
                    String[] files = {"exp", "profile.json", "kernelsu.ko",
                            "ko-syms-kernelsu.txt", "ko-syms-33554.txt", "ko-syms-32715.txt",
                            "ko-syms-nova.txt", "ko-syms-resukisu.txt", "ko-syms-fina.txt",
                            "ko-syms-fina-33224.txt",
                            "prepko.sh", "finish.sh", "fix.sh", "one.sh"};
                    for (String n : files) {
                        copyAsset(kit, n);
                    }
                    sb.append("kit 已就绪（" + files.length + " 个文件）\n");
                } catch (Throwable t) {
                    sb.append("部署失败：" + t + "\n");
                }
                final String res = sb.toString();
                exec("mkdir -p " + DIR + " && cp -f "
                        + new File(getExternalFilesDir(null), "kit").getAbsolutePath()
                        + "/* " + DIR + "/ && chmod 755 " + DIR
                        + "/*.sh " + DIR + "/exp " + DIR + "/prepko.sh 2>/dev/null; "
                        + "echo DEPLOY_OK", new Callback() {
                    public void onDone(String out) {
                        cb.onDone(res + (out.contains("DEPLOY_OK") ? "kit 已同步\n" : out));
                    }
                });
            }
        }).start();
    }

    private void copyAsset(File kit, String name) throws Exception {
        InputStream in = getAssets().open(name);
        FileOutputStream out = new FileOutputStream(new File(kit, name));
        byte[] buf = new byte[1 << 16];
        int n;
        while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
        in.close();
        out.close();
    }

    /* ---------------- Shizuku shell ---------------- */

    interface Callback { void onDone(String out); }

    private void exec(final String cmd, final Callback cb) {
        new Thread(new Runnable() {
            public void run() {
                final StringBuilder sb = new StringBuilder();
                try {
                    moe.shizuku.server.IShizukuService svc =
                            moe.shizuku.server.IShizukuService.Stub.asInterface(
                                    new rikka.shizuku.ShizukuBinderWrapper(Shizuku.getBinder()));
                    final moe.shizuku.server.IRemoteProcess p =
                            svc.newProcess(new String[]{"/system/bin/sh", "-c", cmd}, null, null);
                    if (p == null) {
                        sb.append("[Shizuku 返回空进程]\n");
                    } else {
                        java.io.BufferedReader br = new java.io.BufferedReader(
                                new java.io.InputStreamReader(new java.io.FileInputStream(
                                        p.getInputStream().getFileDescriptor())));
                        String line;
                        while ((line = br.readLine()) != null) sb.append(line).append('\n');
                        try { p.waitFor(); } catch (Throwable ignored) { }
                    }
                } catch (Throwable t) {
                    sb.append("[执行失败] ").append(t).append('\n');
                }
                final String out = sb.toString();
                ui.post(new Runnable() {
                    public void run() { cb.onDone(out); }
                });
            }
        }).start();
    }

    private File logFile() {
        return new File(getExternalFilesDir(null), "last-run.txt");
    }

    private void appendLog(String s) {
        String cur = logView.getText().toString();
        if (cur.equals("等待操作…")) cur = "";
        String t = cur + s;
        if (t.length() > 8000) {
            t = "…（前略，完整内容请「导出日志」）\n" + t.substring(t.length() - 8000);
        }
        logView.setText(t);
    }

    private void loadPrevLog() {
        try {
            File f = logFile();
            if (!f.exists()) return;
            byte[] b = new byte[(int) Math.min(f.length(), 8192)];
            java.io.FileInputStream in = new java.io.FileInputStream(f);
            int n = in.read(b);
            in.close();
            if (n > 0) {
                String t = new String(b, 0, n, "UTF-8");
                if (t.length() > 2500) t = "…（前略）\n" + t.substring(t.length() - 2500);
                logView.setText("上次运行日志：\n" + t);
            }
        } catch (Throwable ignored) { }
    }

    private boolean shizukuReady() {
        try {
            return Shizuku.pingBinder()
                    && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable t) {
            return false;
        }
    }

    private String ts() {
        return new java.text.SimpleDateFormat("yyyyMMdd-HHmmss", java.util.Locale.US)
                .format(new java.util.Date());
    }

    private String readLocalLog() {
        try {
            File f = logFile();
            if (!f.exists()) return "";
            byte[] b = new byte[(int) f.length()];
            java.io.FileInputStream in = new java.io.FileInputStream(f);
            int n = in.read(b);
            in.close();
            return new String(b, 0, n, "UTF-8");
        } catch (Throwable t) {
            return "";
        }
    }

    /** 导出：先收集日志，再弹出系统文件选择器，让用户自己选保存位置。 */
    private void exportLogs() {
        final StringBuilder sb = new StringBuilder();
        sb.append("== 时间 ==\n").append(new java.util.Date().toString()).append("\n\n");
        sb.append("== App 最后运行 ==\n").append(readLocalLog()).append("\n");

        if (!shizukuReady()) {
            sb.append("(没有 Shizuku，仅导出 App 日志)\n");
            launchSavePicker(sb.toString());
            return;
        }
        exec("D=" + DIR + "; { echo '== finish.log =='; cat $D/finish.log 2>/dev/null; "
                + "echo; echo '== exp-run.log（尾 150 行） =='; tail -150 $D/exp-run.log 2>/dev/null; "
                + "echo; echo '== 目录 =='; ls -l $D 2>/dev/null; }", new Callback() {
            public void onDone(String out) {
                sb.append("\n").append(out);
                launchSavePicker(sb.toString());
            }
        });
    }

    private void launchSavePicker(String content) {
        pendingExport = content;
        try {
            Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
            i.addCategory(Intent.CATEGORY_OPENABLE);
            i.setType("text/plain");
            i.putExtra(Intent.EXTRA_TITLE, "oneroot-log-" + ts() + ".txt");
            startActivityForResult(i, REQ_EXPORT);
            toast("选择保存位置");
        } catch (Throwable t) {
            toast("打不开文件选择器：" + t);
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQ_EXPORT) return;
        if (resultCode != RESULT_OK || data == null || data.getData() == null) {
            toast("已取消导出");
            return;
        }
        Uri uri = data.getData();
        try {
            OutputStream os = getContentResolver().openOutputStream(uri);
            if (os == null) { toast("写入失败"); return; }
            os.write((pendingExport == null ? "" : pendingExport).getBytes("UTF-8"));
            os.close();
            toast("已保存到所选位置");
            logView.append("\n[导出] " + uri + "\n");
        } catch (Throwable t) {
            toast("写入失败：" + t);
        }
    }

    private void clearAllLogs() {
        if (!shizukuReady()) { toast("先授权 Shizuku"); return; }
        final String dir = getExternalFilesDir(null).getAbsolutePath();
        exec("D=" + DIR + "; rm -f '" + dir + "/last-run.txt' $D/finish.log $D/*.log 2>/dev/null; "
                + "echo CLEARED; ls -l $D 2>/dev/null | head -5", new Callback() {
            public void onDone(String out) {
                logView.setText("等待操作…");
                toast(out.contains("CLEARED") ? "日志已清除（不影响本 boot 已用掉的状态）" : "清除失败");
                checkState();
            }
        });
    }

    private void saveLog(String s) {
        try {
            File f = new File(getExternalFilesDir(null), "last-run.txt");
            FileOutputStream fo = new FileOutputStream(f, true);
            fo.write(s.getBytes("UTF-8"));
            fo.close();
        } catch (Throwable ignored) { }
    }

    private void clearLog() {
        try {
            File f = new File(getExternalFilesDir(null), "last-run.txt");
            if (f.exists()) f.delete();
        } catch (Throwable ignored) { }
    }

    private void toast(final String s) {
        ui.post(new Runnable() {
            public void run() {
                Toast.makeText(MainActivity.this, s, Toast.LENGTH_SHORT).show();
            }
        });
    }
}
