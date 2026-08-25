"""
Find the correct device to use for blocking.
The device list should be available via the OpenAPI or internal API.
Let's search for it.
"""
import sys, os, json, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from zhulong.config import load_config
from zhulong.xdr.aksk import Signature
from zhulong.xdr.session import ConsoleSession
import requests, urllib3
urllib3.disable_warnings()

cfg = load_config()
sig = Signature(auth_code=cfg.xdr.auth_code)
B = cfg.xdr.base_url.rstrip("/")

session = requests.Session()
session.verify = False
session.trust_env = False

# === Method 1: OpenAPI - find device-related APIs ===
print("=== OpenAPI: Find device/list APIs ===")
with open("../_pdf_text/openapi_specs.json", "r", encoding="utf-8") as f:
    specs = json.load(f)

device_apis = []
for s in specs:
    uri = s.get("uri", "")
    name = s.get("name", "")
    if any(kw in uri.lower() + name for kw in ["device", "联动", "资产", "asset", "host"]):
        device_apis.append({"uri": uri, "name": name, "reqType": s.get("reqType", 0)})
        print(f"  {uri}: {name}")

# === Method 2: Try OpenAPI device APIs ===
print("\n=== Try OpenAPI device APIs ===")
for api in device_apis[:10]:
    url = B + api["uri"]
    payload = json.dumps({}, ensure_ascii=True)
    headers = sig.sign_headers("POST", url, params={}, payload=payload,
                              extra_headers={"Content-Type": "application/json"})
    try:
        r = session.post(url, headers=headers, data=payload, timeout=15)
        j = r.json() if r.text else {}
        code = j.get("code", "?")
        msg = j.get("message", "")
        data = j.get("data", {})
        if code == "Success" or data:
            print(f"  {api['uri']}: code={code} msg={msg[:50]}")
            if isinstance(data, dict):
                total = data.get("total", 0)
                items = data.get("item", data.get("list", []))
                if total > 0 or (isinstance(items, list) and items):
                    print(f"    total={total} items={len(items) if isinstance(items, list) else 'N/A'}")
                    if isinstance(items, list) and items:
                        for item in items[:3]:
                            print(f"    {json.dumps(item, ensure_ascii=False)[:150]}")
    except Exception as e:
        print(f"  {api['uri']}: error {str(e)[:60]}")

# === Method 3: Use console session to find the response/device page ===
print("\n=== Console: Find linked devices ===")
cs = ConsoleSession(cfg.xdr.base_url, cfg.xdr.username, cfg.xdr.password)
cs.login()
h = cs._h()
h["Content-Type"] = "application/json"

# The "联动设备" (linked devices) are the devices that can execute block rules
# These are typically firewalls (AF) or other security devices
# Let's search the internal API
linked_device_paths = [
    "/ngsoc/RESPONSE/api/v1/devices",
    "/ngsoc/RESPONSE/api/v1/device/list",
    "/ngsoc/RESPONSE/api/v1/linkdevices",
    "/ngsoc/RESPONSE/api/v1/linkdevice/list",
    "/ngsoc/api/v1/response/devices",
    "/ngsoc/api/v1/devices",
    "/api/xdr/v1/devices",
    "/api/xdr/v1/linked/devices",
    "/ngsoc/DEVICE/api/v1/devices",
    "/ngsoc/DEVICE/api/v1/device/list",
]

for path in linked_device_paths:
    for method in ["POST", "GET"]:
        try:
            if method == "POST":
                r = cs.sess.post(B + path, headers=h, json={"page": 1, "pageSize": 20}, verify=False, timeout=10)
            else:
                r = cs.sess.get(B + path, headers=h, verify=False, timeout=10)
            if r.status_code == 200 and r.text[:1] in ["{", "["]:
                j = r.json()
                data = j.get("data", {})
                if isinstance(data, dict) and (data.get("list") or data.get("item") or data.get("data")):
                    items = data.get("list") or data.get("item") or data.get("data")
                    if isinstance(items, list) and items:
                        print(f"\n  FOUND: {method} {path} -> {len(items)} devices")
                        for d in items[:5]:
                            dev_id = d.get("id") or d.get("devId") or d.get("uuid") or d.get("deviceId")
                            dev_name = d.get("name") or d.get("deviceName") or d.get("hostName")
                            dev_type = d.get("type") or d.get("devType") or d.get("productType")
                            dev_ip = d.get("ip") or d.get("ipAddress") or d.get("manageIp")
                            print(f"    devId={dev_id} type={dev_type} name={dev_name} ip={dev_ip}")
                            print(f"    Full: {json.dumps(d, ensure_ascii=False)[:200]}")
                        break
        except:
            pass

# === Method 4: Try to find the block device list from the XDR OpenAPI ===
print("\n=== OpenAPI: Try block-related device APIs ===")
block_device_apis = [
    "/api/xdr/v1/responses/devices",
    "/api/xdr/v1/responses/blockiprule/devices",
    "/api/xdr/v1/responses/linkdevices",
    "/api/xdr/v1/responses/blockiprule/linkdevices",
]

for uri in block_device_apis:
    url = B + uri
    payload = json.dumps({}, ensure_ascii=True)
    headers = sig.sign_headers("POST", url, params={}, payload=payload,
                              extra_headers={"Content-Type": "application/json"})
    try:
        r = session.post(url, headers=headers, data=payload, timeout=15)
        if r.status_code != 404 and r.text[:1] in ["{", "["]:
            j = r.json() if r.text else {}
            print(f"  {uri}: status={r.status_code} code={j.get('code', '?')} msg={j.get('message', '')[:60]}")
            if j.get("data"):
                print(f"    data: {json.dumps(j['data'], ensure_ascii=False)[:200]}")
    except:
        pass

# === Method 5: Get from assets API with filters ===
print("\n=== OpenAPI: Assets with productType filter ===")
asset_specs = [s for s in specs if "assets" in s.get("uri", "").lower()]
for s in asset_specs[:5]:
    print(f"  {s['uri']}: {s['name']}")
    params = s.get("request", [])
    for p in params[:3]:
        if p.get("paramKey") in ["productType", "deviceType", "type"]:
            print(f"    {p['paramKey']}: default={p.get('paramValue', '?')}")
