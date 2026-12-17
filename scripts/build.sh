#!/bin/bash
# build.sh —— 交叉编译设备端二进制（msvd + wss_client），输出到 dist/
# 用法: TOOLCHAIN=/path/to/arm-linux-gnueabi/bin MBEDTLS_OUT=/path/to/mbedtls_out bash scripts/build.sh
set -e
ROOT=$(cd "$(dirname "$0")/.." && pwd)
CC=${CC:-${TOOLCHAIN:+$TOOLCHAIN/}arm-linux-gnueabi-gcc}
STRIP=${STRIP:-${CC%gcc}strip}
OUT=${OUT:-$ROOT/dist}
MBEDTLS_OUT=${MBEDTLS_OUT:-}
mkdir -p "$OUT"
echo "[1/3] msvd ($CC)"
python3 "$ROOT/scripts/gen_web_assets.py"
"$CC" -Os -ffunction-sections -fdata-sections -Wl,--gc-sections -static -pthread -o "$OUT/msvd" "$ROOT/src/msvd.c"
"$STRIP" "$OUT/msvd" 2>/dev/null || true
echo "[2/3] wss_client ($CC)"
if [ -z "$MBEDTLS_OUT" ] || [ ! -f "$MBEDTLS_OUT/libmbedtls.a" ]; then
  echo "  MBEDTLS_OUT 未设置或缺少 libmbedtls.a，跳过 wss_client。先运行 scripts/build_mbedtls.sh" >&2
else
  "$CC" -Os -ffunction-sections -fdata-sections -Wl,--gc-sections -I"$MBEDTLS_OUT" -o "$OUT/wss_client" "$ROOT/device/wss_client.c" "$MBEDTLS_OUT/libmbedtls.a"
  "$STRIP" "$OUT/wss_client" 2>/dev/null || true
fi
echo "[3/3] 产物:"; ls -la "$OUT"
