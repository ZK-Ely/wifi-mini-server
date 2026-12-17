#!/bin/sh
# 设备端安装脚本（通过 adb shell sh install.sh 运行，root）
# 将同目录的 msvd、wss_client、global.sh、wss.conf.example 部署到 /mnt/userdata/msrv
set -e
DIR=$(cd "$(dirname "$0")" && pwd)
BASE=/mnt/userdata/msrv
echo "[1/4] 创建目录 $BASE"
mkdir -p $BASE
echo "[2/4] 复制程序与脚本"
cp -f "$DIR/msvd" "$BASE/msvd" 2>/dev/null || true
cp -f "$DIR/wss_client" "$BASE/wss_client" 2>/dev/null || true
cp -f "$DIR/global.sh" "$BASE/global.sh"
chmod 755 $BASE/msvd $BASE/wss_client $BASE/global.sh 2>/dev/null || true
if [ ! -f "$BASE/wss.conf" ]; then
  if [ -f "$DIR/wss.conf.example" ]; then
    cp "$DIR/wss.conf.example" "$BASE/wss.conf"
    chmod 600 "$BASE/wss.conf"
    echo "  已生成 $BASE/wss.conf —— 请填入 token= 你的 DEVICE_TOKEN 后重新运行或重启"
  fi
fi
echo "[3/4] 安装开机钩子 (nv path_sh)"
nv set path_sh=$BASE
nv set twcloud_enable=0
nv set tw_fota_dm=0
nv set dial_mode=manual_dial
nv save
sync
echo "[4/4] 完成。重启设备后生效：reboot"
echo "  访问 http://<设备局域网IP>:8080/ 用初始密码登录（初始密码见 $BASE/initial_password）"
