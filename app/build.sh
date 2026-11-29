#!/bin/bash
set -e
SDK=/root/workspace/cve99491
BT=$SDK/sdkbt/android-14
AJ=$SDK/sdkplat/android-34/android.jar
JAVAC=/usr/lib/jvm/java-17-openjdk-arm64/bin/javac
KEYTOOL=/usr/lib/jvm/java-17-openjdk-arm64/bin/keytool
rm -rf out && mkdir -p out/classes out/dex
echo "[1] aapt2 link"
/usr/bin/aapt2 link -o out/base.apk --manifest AndroidManifest.xml -I $AJ \
  --min-sdk-version 24 --target-sdk-version 29 -A assets
echo "[2] javac"
$JAVAC -source 8 -target 8 -nowarn -bootclasspath $AJ \
  -cp api.jar:provider.jar:aidl.jar:shared.jar -d out/classes $(find src -name '*.java')
echo "[3] d8"
/usr/lib/jvm/java-17-openjdk-arm64/bin/java -cp $BT/lib/d8.jar com.android.tools.r8.D8 --lib $AJ --min-api 24 --output out/dex \
  api.jar provider.jar aidl.jar shared.jar $(find out/classes -name '*.class')
echo "[4] package"
cd out && python3 - <<'PY'
import zipfile,shutil
shutil.copy("base.apk","app.apk")
z=zipfile.ZipFile("app.apk","a",zipfile.ZIP_DEFLATED)
z.write("dex/classes.dex","classes.dex")
z.close()
print("entries", zipfile.ZipFile("app.apk").namelist()[:8])
PY
echo "[5] align + sign"
cd ..
/usr/bin/zipalign -f 4 out/app.apk out/aligned.apk
KS=dsh-release.keystore
KSPASS=dsh-oneroot-2026
if [ ! -f $KS ]; then
  $KEYTOOL -genkeypair -v -keystore $KS -storepass $KSPASS -keypass $KSPASS \
    -alias dsh -keyalg RSA -keysize 3072 -validity 10000 \
    -dname "CN=David Song, OU=PD2505 Dev, O=DSH, L=Shanghai, ST=Shanghai, C=CN" >/dev/null 2>&1
fi
/usr/lib/jvm/java-17-openjdk-arm64/bin/java -jar /usr/lib/android-sdk/build-tools/29.0.3/apksigner.jar sign --ks $KS --ks-pass pass:$KSPASS --key-pass pass:$KSPASS \
  --out PD2505-one.apk out/aligned.apk
/usr/lib/jvm/java-17-openjdk-arm64/bin/java -jar /usr/lib/android-sdk/build-tools/29.0.3/apksigner.jar verify --print-certs PD2505-one.apk | head -5
ls -lh PD2505-one.apk
