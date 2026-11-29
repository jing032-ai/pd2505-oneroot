#!/system/bin/sh
# fix.sh —— 已加载但与管理器版本不匹配时：卸载旧模块，改装管理器自带模块
D=/data/local/tmp/oneroot
MGR=$(cat "$D/mgr" 2>/dev/null); [ -n "$MGR" ] || MGR=com.rifsxd.ksunext
KS=$D/ksud_mgr
[ -x "$KS" ] || KS=/data/adb/ksud
[ -x "$KS" ] || { echo "RESULT=FAIL"; echo "ERR=no_ksud"; exit 0; }

MGR="$MGR" D="$D" sh "$D/prepko.sh"
KO=$(cat "$D/ko.path" 2>/dev/null)
[ -s "$KO" ] || { echo "RESULT=FAIL"; echo "ERR=no_ko"; exit 0; }
echo "STEP=unload"
"$KS" unload 2>&1
sleep 1
echo "STEP=insmod $KO"
case "$(head -1 /proc/kallsyms 2>/dev/null | cut -c1-16)" in
  0000000000000000*) echo 0 > /proc/sys/kernel/kptr_restrict 2>/dev/null ;;
esac
"$KS" insmod "$KO" allow_shell=1 2>&1
for d in kernelsu dshtestx; do
  [ -w "/sys/module/$d/parameters/allow_shell" ] && echo 1 > "/sys/module/$d/parameters/allow_shell" 2>/dev/null
done
sh "$D/finish.sh" >/dev/null 2>&1
if /system/bin/su -c id 2>/dev/null | grep -q 'uid=0'; then
  INFO=$(/system/bin/su -c "/data/adb/ksud debug info" 2>/dev/null)
  echo "RESULT=OK"
  echo "VERSION=$(echo "$INFO" | sed -n 's/^version: //p' | head -1)"
  echo "UAPI=$(echo "$INFO" | sed -n 's/^uapi_version: //p' | head -1)"
else
  echo "RESULT=FAIL"
fi
