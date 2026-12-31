#!/bin/bash
set -euo pipefail
export JAVA_HOME="${JAVA_HOME:-/workspace/jdk17}"
export PATH=$JAVA_HOME/bin:$PATH
SDK="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-/workspace/android-sdk}}"
BT=$SDK/build-tools/34.0.0
AJ=$SDK/platforms/android-34/android.jar
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC=$ROOT/app/src/main
OUT=$ROOT/build
rm -rf "$OUT"; mkdir -p "$OUT/compiled" "$OUT/classes" "$OUT/dex"
"$BT/aapt2" compile --dir "$SRC/res" -o "$OUT/compiled/"
"$BT/aapt2" link --auto-add-overlay -o "$OUT/unsigned.apk" -I "$AJ" --manifest "$SRC/AndroidManifest.xml" \
    -R $(ls "$OUT/compiled/"*.flat | tr '\n' ' ' | sed 's/ $//; s/ / -R /g' | sed 's/^-R //') \
    -A "$SRC/assets" \
    --min-sdk-version 26 --target-sdk-version 35 --version-code 6 --version-name 2.1.0 \
    --java "$OUT"
javac -source 8 -target 8 -Xlint:-options -classpath "$AJ" -d "$OUT/classes" $(find "$SRC/java" "$OUT" -name '*.java')
"$BT/d8" --release --min-api 26 --lib "$AJ" --output "$OUT/dex" $(find "$OUT/classes" -name '*.class')
cp "$OUT/unsigned.apk" "$OUT/withdex.apk"
(cd "$OUT/dex" && zip -q "$OUT/withdex.apk" classes*.dex)
"$BT/zipalign" -f -p 4 "$OUT/withdex.apk" "$OUT/aligned.apk"
if [ -z "${KSPW:-}" ] && [ -f "$ROOT/keystore-password.txt" ]; then
    KSPW="$(tr -d "\r\n" < "$ROOT/keystore-password.txt")"
fi
: "${KSPW:?Set KSPW to your Android keystore password}"
export KSPW
"$BT/apksigner" sign --ks "${SAFEGUARD_KEYSTORE:-$ROOT/safeguard-v12.keystore}" --ks-key-alias "${SAFEGUARD_KEY_ALIAS:-safeguard}" \
    --ks-pass "env:KSPW" --key-pass "env:KSPW" \
    --v1-signing-enabled true --v2-signing-enabled true --v3-signing-enabled true \
    --out "$ROOT/KidsTeensSafeGuard-2.1.0.apk" "$OUT/aligned.apk"
echo BUILD_OK
