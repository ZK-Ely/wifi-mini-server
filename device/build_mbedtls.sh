#!/bin/bash
# build_mbedtls.sh —— 用精简配置编译 mbedTLS 静态库
# 用法: build_mbedtls.sh <mbedtls源目录> <输出目录> [CC]
set -e
SRC="$1"; OUT="$2"; CC="${3:-gcc}"
HERE="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$OUT"
cp "$HERE/mbedtls_user_config.h" "$OUT/mbedtls_user_config.h"
cd "$SRC/library"
OBJ="$OUT/obj"; mkdir -p "$OBJ"
CFLAGS="-O2 -ffunction-sections -fdata-sections -DMBEDTLS_CONFIG_FILE=\"mbedtls_user_config.h\" -I$OUT -I../include -I../library -I."
for f in *.c; do
  o="$OBJ/${f%.c}.o"
  "$CC" $CFLAGS -c "$f" -o "$o" &
  while [ "$(jobs -r | wc -l)" -ge 4 ]; do wait -n; done
done
wait
AR="ar"
case "$CC" in *-gcc) AR="${CC%gcc}ar" ;; esac
"$AR" rcs "$OUT/libmbedtls.a" "$OBJ"/*.o
ls -la "$OUT/libmbedtls.a"
