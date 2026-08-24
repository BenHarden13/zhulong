# -*- coding: utf-8 -*-
"""定位联动码控制台 API：拉取 apex-business 子应用资源 → 在 chunk 里挖 authCode 接口路径。"""
import os
import re
import sys

sys.path.insert(0, ".")
from zhulong.config import XDRConfig
from zhulong.xdr.session import ConsoleSession

cfg = XDRConfig(password=os.environ.get("XDR_PASSWORD", ""))
s = ConsoleSession(cfg.base_url, cfg.username, cfg.password)
assert s.login(), "login failed"
print("LOGIN OK")
B = cfg.base_url


def get(path):
    try:
        r = s.sess.get(B + path, headers=s._h(), verify=False, timeout=20)
        return r
    except Exception as e:
        print("ERR", path, e)
        return None


# 1) 探子应用入口
entries = ["/apex-business/", "/apex-business/index.html", "/apex-business/remoteEntry.js",
           "/apex-base/remoteEntry.js", "/apex-business/cdn/remoteEntry.js"]
html = None
for ep in entries:
    r = get(ep)
    if r is not None and r.status_code == 200 and not r.text.strip().startswith("<!doctype html>\n<html lang=\"en\"><head><meta charSet=\"utf-8\"/><title>AI"):
        ct = r.headers.get("Content-Type", "")
        body = r.text
        is_spa = "id=\"root\"" in body or "id=\"app\"" in body or "module" in body[:2000]
        print(f"[{r.status_code}] {ep} ct={ct[:20]} len={len(body)} spa={is_spa}")
        if "javascript" in ct or is_spa:
            html = (ep, body)
            if "javascript" in ct:
                break
if not html:
    print("未找到子应用入口")
    sys.exit(1)

# 2) 从 html/js 提取 script 地址
ep, body = html
srcs = re.findall(r'(?:src|url)\s*[=:]\s*["\']([^"\']+\.js)["\']', body)
srcs += re.findall(r'["\']([^"\']*static/js/[^"\']+)["\']', body)
print("scripts:", srcs[:10])
api_hits = set()
for src in srcs[:12]:
    url = src if src.startswith("http") else (B + (src if src.startswith("/") else "/" + src))
    r = s.sess.get(url, verify=False, timeout=20)
    if r.status_code != 200:
        continue
    t = r.text
    for m in re.findall(r'["\'](/api/[a-zA-Z0-9/_{}.-]*(?:auth|code|open|link)[a-zA-Z0-9/_{}.-]*)["\']', t, re.I):
        api_hits.add(m)
    for m in re.findall(r'["\']([a-zA-Z0-9/_-]*authCode[a-zA-Z0-9/_-]*)["\']', t, re.I):
        api_hits.add(m)
    print(f"  chunk {src[-40:]} len={len(t)} hits={len(api_hits)}")
    if api_hits:
        break
print("API candidates:", sorted(api_hits))
