#!/system/bin/sh
# prepko.sh —— 从「当前管理器」APK 里取 ksud 与内嵌内核模块，并生成该管理器的 profile。
#
# 只读管理器 APK；只写 $D。不加载模块、不碰任何分区。
# 支持改名/混淆 ksud 的管理器（例如 SukiSU Nova 的 librhzssgyojq.so）：
#   1) 优先 libksud.so
#   2) 逐个试 <lib>.so --version，输出含 ksud 即命中
#   3) 再按 体积>1MB + 含 late-load 字样 兜底
#
# 产物：
#   $D/ksud             管理器自带的 ksud
#   $D/ksud_mgr         同上（finish.sh 用）
#   $D/kernelsu_mgr.ko  管理器自带的内核模块
#   $D/profile.$MGR.json 把 lib 路径换成本管理器实际库名的 profile
#   $D/ko.path          模块路径（成功时才写）

D=${D:-/data/local/tmp/oneroot}
MGR=${MGR:-$(cat "$D/mgr" 2>/dev/null)}
[ -n "$MGR" ] || MGR=com.rifsxd.ksunext
KMI=${KMI:-}

if [ -z "$KMI" ]; then
  case "$(uname -r)" in
    6.18*) KMI=android17-6.18 ;;
    6.12*) KMI=android16-6.12 ;;
    6.6*)  KMI=android15-6.6 ;;
    6.1*)  KMI=android14-6.1 ;;
    5.15*) KMI=android14-5.15 ;;
    5.10*) KMI=android13-5.10 ;;
    *)     KMI="" ;;
  esac
fi
[ -n "$KMI" ] || { echo "[prepko] 未知 KMI"; exit 1; }

rm -f "$D/ko.path" "$D/kernelsu_mgr.ko" "$D/ksud" "$D/ksud_mgr" "$D/.kp" 2>/dev/null
rm -f "$D/cache/ksud" "$D/cache/libksud.so" 2>/dev/null

APK=$(pm path "$MGR" 2>/dev/null | sed -n 's/^package://p' | head -1)
[ -n "$APK" ] && [ -f "$APK" ] || { echo "[prepko] 找不到管理器 APK：$MGR"; exit 2; }

LIBV=lib/arm64-v8a
NAME=""
if unzip -l "$APK" 2>/dev/null | grep -q " $LIBV/libksud.so"; then
  NAME=$LIBV/libksud.so
fi

if [ -z "$NAME" ]; then
  echo "[prepko] 没有 libksud.so，扫描 $LIBV/*.so"
  for e in $(unzip -l "$APK" 2>/dev/null | grep -oE "$LIBV/[^ ]+\.so"); do
    unzip -p "$APK" "$e" > "$D/.kp" 2>/dev/null || continue
    [ -s "$D/.kp" ] || continue
    chmod 755 "$D/.kp" 2>/dev/null
    V=$("$D/.kp" --version 2>/dev/null | head -1)
    case "$V" in
      *ksud*) NAME=$e; echo "[prepko] ksud <- $e ($V)"; break ;;
    esac
  done
fi

if [ -z "$NAME" ]; then
  echo "[prepko] --version 未命中，按体积 + late-load 再扫"
  for e in $(unzip -l "$APK" 2>/dev/null | grep -oE "$LIBV/[^ ]+\.so"); do
    unzip -p "$APK" "$e" > "$D/.kp" 2>/dev/null || continue
    SZ=$(wc -c < "$D/.kp" 2>/dev/null | tr -d ' ')
    [ "${SZ:-0}" -gt 1000000 ] 2>/dev/null || continue
    if grep -q 'late-load' "$D/.kp" 2>/dev/null; then
      chmod 755 "$D/.kp" 2>/dev/null
      NAME=$e; echo "[prepko] ksud <- $e (late-load, $SZ B)"; break
    fi
  done
fi

[ -n "$NAME" ] || { echo "[prepko] 找不到 ksud：$MGR"; rm -f "$D/.kp"; exit 3; }
BN=$(basename "$NAME")

unzip -p "$APK" "$NAME" > "$D/ksud" 2>/dev/null
if [ ! -s "$D/ksud" ] && [ -s "$D/.kp" ]; then
  cp -f "$D/.kp" "$D/ksud"
fi
rm -f "$D/.kp"
[ -s "$D/ksud" ] || { echo "[prepko] 解不出 $NAME"; exit 3; }
chmod 755 "$D/ksud" 2>/dev/null
cp -f "$D/ksud" "$D/ksud_mgr" 2>/dev/null

# exp 预装步骤会优先用这两个位置，必须换成当前管理器的 ksud，避免跨管理器串味
cp -f "$D/ksud" /data/local/tmp/ksud 2>/dev/null
chmod 755 /data/local/tmp/ksud 2>/dev/null
rm -f /data/local/tmp/cve99491/ksud 2>/dev/null
mkdir -p /data/local/tmp/cve99491 2>/dev/null
cp -f "$D/ksud" /data/local/tmp/cve99491/ksud 2>/dev/null
chmod 755 /data/local/tmp/cve99491/ksud 2>/dev/null

# 生成该管理器的 profile（把 ksud 库路径换成实际名字）
BASE=$D/profile.json
[ -s "$BASE" ] || BASE=/data/local/tmp/oneroot/profile.json
sed -e "s#\"ksu_manager\": *\"[^\"]*\"#\"ksu_manager\": \"$MGR\"#" \
    -e "s#\"ksu_lib_subpath\": *\"[^\"]*\"#\"ksu_lib_subpath\": \"lib/arm64/$BN\"#" \
    -e "s#\"ksu_lib_subpath_v8a\": *\"[^\"]*\"#\"ksu_lib_subpath_v8a\": \"lib/arm64-v8a/$BN\"#" \
    -e "s#\"ksu_ksud_name\": *\"[^\"]*\"#\"ksu_ksud_name\": \"$BN\"#" \
    "$BASE" > "$D/profile.$MGR.json" 2>/dev/null

# 抽内嵌模块
KO="$D/kernelsu_mgr.ko"
"$D/ksud" debug extract-binary "${KMI}_kernelsu.ko" "$KO" >/dev/null 2>&1
if [ ! -s "$KO" ]; then
  "$D/ksud" debug extract-binary "aarch64_${KMI}_kernelsu.ko" "$KO" >/dev/null 2>&1
fi
MAGIC=$(od -An -tx1 -N4 "$KO" 2>/dev/null | tr -d ' \n')
if [ "$MAGIC" = "7f454c46" ]; then
  SZ=$(wc -c < "$KO" 2>/dev/null | tr -d ' ')
  echo "$KO" > "$D/ko.path"
  echo "[prepko] ok manager=$MGR lib=$NAME ko=${SZ}B"
  exit 0
fi
rm -f "$KO"
echo "[prepko] 该管理器没有内嵌 $KMI 模块"
exit 4
