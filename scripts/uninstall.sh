#!/bin/sh
# 卸载设备端组件：恢复 path_sh=/sbin 并删除 /mnt/userdata/msrv
BASE=/mnt/userdata/msrv
pkill -f "$BASE/msvd" 2>/dev/null || true
pkill -f "$BASE/wss_client" 2>/dev/null || true
nv set path_sh=/sbin
nv set twcloud_enable=1
nv set dial_mode=auto_dial
nv save
rm -rf "$BASE"
echo "已卸载，请重启设备。"
