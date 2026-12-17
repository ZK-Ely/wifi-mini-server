#!/bin/bash
# build_all.sh —— 在 Linux/WSL 中一键交叉编译设备端（msvd + wss_client）
# 需要: ARM 交叉编译器 (arm-linux-gnueabi-gcc)、mbedTLS 3.6.x 源码目录
# 用法: MBEDTLS_SRC=/path/mbedtls-3.6.2 bash scripts/build_all.sh
set -e
ROOT=$(cd "$(dirname "$0")/.." && pwd)
MBEDTLS_SRC=${MBEDTLS_SRC:-/usr/src/mbedtls}
BUILD_TMP=${BUILD_TMP:-/tmp/msrv-build}
export CC=${CC:-arm-linux-gnueabi-gcc}
export STRIP=${STRIP:-${CC%gcc}strip}
mkdir -p "$BUILD_TMP/mbedtls"
echo "[1/3] 交叉编译 mbedTLS -> $BUILD_TMP/mbedtls"
bash "$ROOT/device/build_mbedtls.sh" "$MBEDTLS_SRC" "$BUILD_TMP/mbedtls" "$CC" >/dev/null
echo "[2/3] 编译 msvd 与 wss_client"
MBEDTLS_OUT="$BUILD_TMP/mbedtls" bash "$ROOT/scripts/build.sh"
echo "[3/3] 完成，产物在 $ROOT/dist"
