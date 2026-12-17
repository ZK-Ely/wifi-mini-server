#!/usr/bin/env python3
# 把 src/web/index.html 转成 C 头文件 src/web_assets.h（内嵌到 msvd 二进制）
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
src = os.path.join(ROOT, 'src', 'web', 'index.html')
dst = os.path.join(ROOT, 'src', 'web_assets.h')
data = open(src, 'rb').read()
out = ['#ifndef WEB_ASSETS_H', '#define WEB_ASSETS_H', '/* 由 scripts/gen_web_assets.py 从 src/web/index.html 生成，请勿手改 */', 'static const char INDEX_HTML[] =']
chunk = 4000
for i in range(0, len(data), chunk):
    part = data[i:i+chunk]
    # 用 C 字符串转义：非可打印字节用 \xHH
    s = []
    for b in part:
        c = chr(b)
        if c == '\\': s.append('\\\\')
        elif c == '"': s.append('\\"')
        elif c == '\n': s.append('\\n')
        elif c == '\r': s.append('\\r')
        elif c == '\t': s.append('\\t')
        elif 32 <= b < 127: s.append(c)
        else: s.append('\\%03o' % b)
    out.append('  "' + ''.join(s) + '"')
out.append(';')
out.append('#define INDEX_HTML_LEN (sizeof(INDEX_HTML) - 1)')
out.append('#endif')
open(dst, 'w', encoding='utf-8', newline='\n').write('\n'.join(out) + '\n')
print('generated', dst, len(data), 'bytes html ->', os.path.getsize(dst), 'bytes header')
