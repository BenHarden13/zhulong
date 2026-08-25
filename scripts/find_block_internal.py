"""
Use the working console session to:
1. Find the actual block IP page and its API calls
2. Get the device list from internal API
3. Create a block rule via internal API (not OpenAPI)
"""
import sys, os, json, time, re
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from zhulong.config import load_config
from zhulong.xdr.session import ConsoleSession
import requests, urllib3
urllib3.disable_warnings()

cfg = load_config()
cs = ConsoleSession(cfg.xdr.base_url, cfg.xdr.username, cfg.xdr.password)
cs.login()
B = cfg.xdr.base_url.rstrip("/")
h = cs._h()
h["Content-Type"] = "application/json"

# === Step 1: Find JS files from the main page ===
print("=== Finding JS files ===")
r = cs.sess.get(B + "/apex-business/", verify=False, timeout=15)
print(f"  Main page status: {r.status_code} | length: {len(r.text)}")

# Find all script srcs
js_files = re.findall(r'<script[^>]*src=["\']([^"\']+)["\']', r.text)
print(f"  Found {len(js_files)} JS files")
for jsf in js_files[:10]:
    print(f"    {jsf}")

# Also check link href for CSS/other resources
css_files = re.findall(r'<link[^>]*href=["\']([^"\']+)["\']', r.text)
print(f"  Found {len(css_files)} CSS/other files")

# Find SPA route config
print("\n=== Looking for route/API definitions in JS ===")
for jsf in js_files[:15]:
    if not jsf.startswith("http"):
        jsf = B + jsf if jsf.startswith("/") else B + "/" + jsf
    try:
        rjs = cs.sess.get(jsf, verify=False, timeout=10)
        if rjs.status_code != 200:
            continue
        text = rjs.text
        # Look for block/response API paths
        found = re.findall(r'["\'](/[a-z]+/[a-z]+/api/v1/[^"\']*?(?:block|response|device)[^"\']*?)["\']', text, re.I)
        if found:
            print(f"\n  {jsf}:")
            for f in set(found):
                print(f"    {f}")
        
        # Also look for blockIpRule, devType, devId structure
        if "devType" in text or "blockIpRule" in text:
            print(f"\n  *** Found devType/blockIpRule in {jsf} ***")
            # Extract surrounding context
            for pattern in ["devType", "devId", "blockIpRule"]:
                matches = re.findall(r'.{0,100}' + pattern + r'.{0,100}', text)
                for m in matches[:3]:
                    print(f"    {pattern}: {m}")
    except:
        pass

# === Step 2: Try the OpenClaw / SOC skill API (we know it works) ===
print("\n=== Try internal response API ===")
# From the internal_api.py, we know the pattern: /ngsoc/INCIDENT/api/v1/...
# Response module might be /ngsoc/RESPONSE/api/v1/...

response_paths = [
    "/ngsoc/RESPONSE/api/v1/blockiprule/list",
    "/ngsoc/RESPONSE/api/v1/blockiprule/network",
    "/ngsoc/RESPONSE/api/v1/blockiprule/network/add",
    "/ngsoc/RESPONSE/api/v1/blockiprule/network/create",
    "/ngsoc/RESPONSE/api/v1/devices",
    "/ngsoc/RESPONSE/api/v1/device/list",
    "/ngsoc/api/v1/response/blockiprule/list",
    "/ngsoc/api/v1/response/devices",
]

for path in response_paths:
    for method in ["POST", "GET"]:
        try:
            if method == "POST":
                body = {"page": 1, "pageSize": 5}
                r = cs.sess.post(B + path, headers=h, json=body, verify=False, timeout=10)
            else:
                r = cs.sess.get(B + path, headers=h, verify=False, timeout=10)
            
            if r.status_code == 200 and r.text[:1] in ["{", "["]:
                j = r.json()
                if j.get("code") == 200 or j.get("data") or j.get("status") == "ok":
                    print(f"\n  FOUND: {method} {path}")
                    print(f"  code={j.get('code', j.get('status', '?'))}")
                    print(f"  Response: {json.dumps(j, ensure_ascii=False)[:300]}")
                    break
        except:
            pass

# === Step 3: Get device list via assets API ===
print("\n=== Get device list ===")
# The OpenAPI assets/total returned total=0, but the platform clearly has devices
# (it's generating alerts). Let's try the internal asset API.
asset_paths = [
    "/ngsoc/ASSET/api/v1/asset/list",
    "/ngsoc/ASSET/api/v1/assets",
    "/ngsoc/ASSET/api/v1/device/list",
    "/ngsoc/api/v1/assets",
    "/ngsoc/api/v1/asset/list",
    "/ngsoc/api/v1/devices",
]

for path in asset_paths:
    try:
        body = {"page": 1, "pageSize": 5}
        r = cs.sess.post(B + path, headers=h, json=body, verify=False, timeout=10)
        if r.status_code == 200 and r.text[:1] in ["{", "["]:
            j = r.json()
            if j.get("data") and (j.get("code") == 200 or j.get("code") == 0 or j.get("status") == "ok"):
                print(f"  FOUND: POST {path}")
                data = j["data"]
                if isinstance(data, dict):
                    items = data.get("list") or data.get("item") or data.get("data")
                    if isinstance(items, list):
                        print(f"  Got {len(items)} assets/devices!")
                        for d in items[:3]:
                            print(f"    {json.dumps(d, ensure_ascii=False)[:150]}")
                break
    except:
        pass

# === Step 4: Try using the alert data to find device info ===
print("\n=== Extract device info from alert data ===")
with open("logs/real_alerts_live.json", "r", encoding="utf-8") as f:
    alerts = json.load(f)

if alerts:
    alert = alerts[0]
    # Look for device-related fields in the alert
    device_fields = {k: v for k, v in alert.items() if "device" in k.lower() or "dev" in k.lower() or "host" in k.lower() or "asset" in k.lower()}
    print(f"  Device-related fields in alert:")
    for k, v in device_fields.items():
        print(f"    {k}: {json.dumps(v, ensure_ascii=False)[:100]}")
