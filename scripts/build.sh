#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST="$ROOT/dist"
mkdir -p "$DIST"

echo "==> Running go vet..."
(cd "$ROOT" && go vet ./...)

echo "==> Building Windows portable executable (windows/amd64)..."
(cd "$ROOT" && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -o "$DIST/axenet-windows-amd64.exe" .)

echo "==> Building Linux binary (linux/amd64)..."
(cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o "$DIST/axenet-linux-amd64" .)

echo "==> Building Android embedded engine libraries (arm64-v8a & x86_64)..."
mkdir -p "$DIST/android-libs/arm64-v8a" "$DIST/android-libs/x86_64"
(cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="-s -w" -o "$DIST/android-libs/arm64-v8a/libaxenet.so" .)
(cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o "$DIST/android-libs/x86_64/libaxenet.so" .)

# Build signed Android debug APK if Android SDK is installed
SDK="${ANDROID_HOME:-/opt/android-sdk}"
BUILD_TOOLS="$(ls -d "$SDK"/build-tools/* 2>/dev/null | sort -V | tail -n1 || true)"
PLATFORM_JAR="$(ls -d "$SDK"/platforms/android-34/android.jar "$SDK"/platforms/android-35/android.jar 2>/dev/null | head -n1 || true)"

if [[ -n "$BUILD_TOOLS" && -n "$PLATFORM_JAR" ]]; then
  echo "==> Packaging Android APK with $BUILD_TOOLS ..."
  WORK="$ROOT/build/android"
  rm -rf "$WORK"
  mkdir -p "$WORK/gen" "$WORK/classes" "$WORK/compiled_res" "$WORK/apk/lib/arm64-v8a" "$WORK/apk/lib/x86_64"

  "$BUILD_TOOLS/aapt2" compile --dir "$ROOT/android/res" -o "$WORK/compiled_res.zip"
  "$BUILD_TOOLS/aapt2" link \
    -o "$WORK/unsigned.apk" \
    -I "$PLATFORM_JAR" \
    --manifest "$ROOT/android/AndroidManifest.xml" \
    --java "$WORK/gen" \
    "$WORK/compiled_res.zip"

  javac --release 11 -cp "$PLATFORM_JAR" -d "$WORK/classes" \
    "$WORK/gen/com/axenet/toolkit/R.java" \
    "$ROOT/android/src/com/axenet/toolkit/MainActivity.java"

  "$BUILD_TOOLS/d8" --lib "$PLATFORM_JAR" --output "$WORK/apk" $(find "$WORK/classes" -name '*.class')

  cp "$DIST/android-libs/arm64-v8a/libaxenet.so" "$WORK/apk/lib/arm64-v8a/libaxenet.so"
  cp "$DIST/android-libs/x86_64/libaxenet.so" "$WORK/apk/lib/x86_64/libaxenet.so"

  cp "$WORK/unsigned.apk" "$WORK/packed.apk"
  (cd "$WORK/apk" && zip -q -r "$WORK/packed.apk" classes.dex lib/)

  "$BUILD_TOOLS/zipalign" -f 4 "$WORK/packed.apk" "$WORK/aligned.apk"

  KEYSTORE="$WORK/debug.keystore"
  keytool -genkeypair -v -keystore "$KEYSTORE" -storepass android -keypass android \
    -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=AXENET Debug,O=AXENET,C=US" >/dev/null 2>&1

  "$BUILD_TOOLS/apksigner" sign \
    --ks "$KEYSTORE" --ks-pass pass:android --key-pass pass:android \
    --out "$DIST/axenet1.apk" \
    "$WORK/aligned.apk"

  echo "==> Built APK: $DIST/axenet1.apk"
else
  echo "==> Android SDK not found; skipped APK packaging (libaxenet.so binaries were built)."
fi

echo ""
echo "==> Build artifacts:"
ls -lh "$DIST"
