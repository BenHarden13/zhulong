"""
The devices array needs objects with devId (number) and devType.
We need to get the actual device list from the platform.
Let's find the device API by searching the console's webpack chunks.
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

# === Step 1: Find device APIs by searching the console JS ===
print("=== Finding device/block APIs in console JS ===")

# Get the main page and find JS chunks
r = cs.sess.get(B + "/apex-business/", verify=False, timeout=15)
js_files = re.findall(r'src="(/apex-business/[^"]+\.js)"', r.text)
print(f"  Found {len(js_files)} JS files in main page")

# Search JS chunks for device/block related API paths
device_api_patterns = []
block_api_patterns = []
for jsf in js_files[:30]:
    try:
        rjs = cs.sess.get(B + jsf, verify=False, timeout=10)
        if rjs.status_code != 200:
            continue
        # Look for API paths containing "device" or "blockip"
        found_dev = re.findall(r'["\'](/ngsoc/[^"\']*device[^"\']*)["\']', rjs.text, re.I)
        found_block = re.findall(r'["\'](/ngsoc/[^"\']*blockip[^"\']*)["\']', rjs.text, re.I)
        found_resp = re.findall(r'["\'](/ngsoc/[^"\']*response[^"\']*)["\']', rjs.text, re.I)
        if found_dev:
            device_api_patterns.extend(found_dev)
        if found_block:
            block_api_patterns.extend(found_block)
    except:
        pass

# Deduplicate
device_api_patterns = list(set(device_api_patterns))
block_api_patterns = list(set(block_api_patterns))
print(f"\n  Device APIs found: {len(device_api_patterns)}")
for p in device_api_patterns[:10]:
    print(f"    {p}")
print(f"\n  Block IP APIs found: {len(block_api_patterns)}")
for p in block_api_patterns[:10]:
    print(f"    {p}")

# === Step 2: Try the found device APIs ===
print("\n=== Testing device APIs ===")
for path in device_api_patterns[:5]:
    for method in ["POST", "GET"]:
        try:
            if method == "POST":
                r = cs.sess.post(B + path, headers=h, json={"page": 1, "pageSize": 5}, verify=False, timeout=10)
            else:
                r = cs.sess.get(B + path, headers=h, verify=False, timeout=10)
            if r.status_code == 200 and r.text[:1] in ["{", "["]:
                j = r.json()
                if j.get("data"):
                    print(f"  {method} {path}: code={j.get('code', '?')}")
                    data = j["data"]
                    if isinstance(data, dict) and ("list" in data or "item" in data or "data" in data):
                        items = data.get("list") or data.get("item") or data.get("data")
                        if isinstance(items, list):
                            print(f"    Got {len(items)} devices!")
                            for d in items[:3]:
                                print(f"    {json.dumps(d, ensure_ascii=False)[:150]}")
                    elif isinstance(data, list):
                        print(f"    Got {len(data)} devices!")
                        for d in data[:3]:
                            print(f"    {json.dumps(d, ensure_ascii=False)[:150]}")
        except:
            pass

# === Step 3: Try the found block IP APIs ===
print("\n=== Testing block IP APIs ===")
for path in block_api_patterns[:5]:
    try:
        r = cs.sess.post(B + path, headers=h, json={"page": 1, "pageSize": 5}, verify=False, timeout=10)
        if r.status_code == 200 and r.text[:1] in ["{", "["]:
            j = r.json()
            print(f"  POST {path}: code={j.get('code', '?')} data={str(j.get('data', ''))[:100]}")
    except:
        pass

# === Step 4: Try to find block IP creation API format ===
print("\n=== Searching for block IP creation in JS ===")
for jsf in js_files[:30]:
    try:
        rjs = cs.sess.get(B + jsf, verify=False, timeout=10)
        if rjs.status_code != 200:
            continue
        # Look for blockIpRule, devId, devType in JS
        if "blockIpRule" in rjs.text or "devType" in rjs.text:
            print(f"  Found block/devType in: {jsf}")
            # Extract surrounding context
            for pattern in ["blockIpRule", "devType", "devId"]:
                matches = re.findall(r'.{0,80}' + pattern + r'.{0,80}', rjs.text)
                for m in matches[:2]:
                    print(f"    {pattern}: ...{m}...")
            break
    except:
        pass
