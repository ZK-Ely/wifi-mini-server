#!/bin/sh
# /mnt/userdata/msrv/global.sh —— 由 nv path_sh 钩子调用（root）
# 先加载原厂 /sbin/global.sh 保留原有逻辑，再启动 msvd 与 wss_client。
if [ -f /sbin/global.sh ]; then . /sbin/global.sh; fi
BASE=/mnt/userdata/msrv
[ -x $BASE/msvd ] || return 0
# 单实例：msvd 自带端口绑定，重复启动会失败，这里简单防重
if ! ps | grep -v grep | grep -q '/mnt/userdata/msrv/msvd'; then
  ( sleep 15; cd $BASE; ./msvd -d -p 8080 --dir $BASE >/dev/null 2>&1 ) &
fi
# WSS 客户端：等待联网/校时后启动（msvd 或系统脚本提供网络）
if [ -x $BASE/wss_client ] && [ -f $BASE/wss.conf ]; then
  if ! ps | grep -v grep | grep -q '/mnt/userdata/msrv/wss_client'; then
    ( sleep 25; cd $BASE; ./wss_client --config $BASE/wss.conf >> /tmp/wss_client.log 2>&1 ) &
  fi
fi
