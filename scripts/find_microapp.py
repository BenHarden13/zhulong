# -*- coding: utf-8 -*-
"""带会话探微应用配置/webpack清单，找 apex-business 子应用的 chunk 入口。"""
import json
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


def probe(ep):
    try:
        r = s.sess.get(B + ep, headers=s._h(), verify=False, timeout=15)
    except Exception as e:
        return None
    if r.status_code != 200:
        return None
    ct = r.headers.get("Content-Type", "")
    body = r.text
    if not body or body.strip()[:15].lower().startswith("<!doctype html") and "json" not in ct:
        # SPA 回退页特征：含 <div id="root"> 且长度小
        if "id=\"root\"" in body[:2000]:
            return None
    return (ep, ct, body)


# 1) cmp/微应用配置
cands = [
    "/api/apex/cmp/v1/clusters/platform", "/api/apex/cmp/v1/microapps", "/api/apex/cmp/v1/apps",
    "/api/apex/cmp/v1/modules", "/api/apex/cmp/v1/menus", "/api/apex/cmp/v1/features",
    "/apex-business/asset-manifest.json", "/apex-business/config.json", "/apex-business/version.json",
    "/apex-base/asset-manifest.json", "/apex/apex-business/remoteEntry.js",
    "/apex-business/remoteEntry.js", "/apex-base/remoteEntry.js",
    "/apex-business/main.js", "/apex-business/index.js",
]
found = {}
for ep in cands:
    r = probe(ep)
    if r:
        ep, ct, body = r
        print(f"[200] {ep} ct={ct[:24]} len={len(body)}")
        found[ep] = body[:2000]

# 2) 主 SPA 首页里的 script/资源引用
r = s.sess.get(B + "/", verify=False, timeout=15)
html = r.text
print(f"\n首页 len={len(html)}")
srcs = re.findall(r'(?:src|href)\s*=\s*["\']([^"\']+\.(?:js|json))["\']', html)
print("首页资源:", srcs[:15])
for src in srcs[:10]:
    url = src if src.startswith("/") else "/" + src
    rr = s.sess.get(B + url, verify=False, timeout=15)
    if rr.status_code == 200 and "javascript" in rr.headers.get("Content-Type", ""):
        t = rr.text
        hits = re.findall(r'["\']([^"\']*(?:apex-business|remoteEntry|microApp)[^"\']*)["\']', t)
        print(f"  {url[-50:]} len={len(t)} 微应用线索: {list(set(hits))[:6]}")
        found["chunk:" + url] = t[:3000]

json.dump(found, open("../_pdf_text/microapp_probe.json", "w", encoding="utf-8"),
          ensure_ascii=False, indent=2)
print("\nsaved microapp_probe.json")
