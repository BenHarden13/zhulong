"""
Scan devId 1-50 with AF type to find a working device.
devId=1 AF gave a different error (not "设备信息获取失败"), so it might be a valid device.
"""
import sys, os, json, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from zhulong.config import load_config
from zhulong.xdr.aksk import Signature
import requests, urllib3
urllib3.disable_warnings()

cfg = load_config()
sig = Signature(auth_code=cfg.xdr.auth_code)
B = cfg.xdr.base_url.rstrip("/")

session = requests.Session()
session.verify = False
session.trust_env = False

def api_post(uri, body):
    url = B + uri
    payload = json.dumps(body, ensure_ascii=True)
    headers = sig.sign_headers("POST", url, params={}, payload=payload,
                              extra_headers={"Content-Type": "application/json"})
    r = session.post(url, headers=headers, data=payload, timeout=30)
    try:
        return r.status_code, r.json()
    except:
        return r.status_code, {"raw": r.text[:200]}

# === Scan devId 1-50 with AF type ===
print("=== Scan devId 1-50 with AF type ===")
results = []
for dev_id in range(1, 51):
    body = {
        "reason": "AI block test",
        "timeType": "forever",
        "timeValue": 10,
        "timeUnit": "d",
        "name": "test_block",
        "blockIpRule": {"type": "SRC_IP", "mode": "in", "view": ["192.168.100.100"]},
        "devices": [{"devId": dev_id, "devType": "AF"}],
    }
    status, j = api_post("/api/xdr/v1/responses/blockiprule/network", body)
    code = j.get("code", "?")
    msg = j.get("message", "")
    
    # Categorize the response
    if "设备信息获取失败" in msg:
        category = "NOT_FOUND"
    elif "联动设备类型校验失败" in msg:
        category = "TYPE_MISMATCH"
    elif code == "Success":
        category = "SUCCESS"
    elif "Error while extracting" in msg:
        category = "EXTRACT_ERROR"
    elif "InternalError" in str(code):
        category = "INTERNAL_ERROR"
    else:
        category = "OTHER"
    
    if category not in ["NOT_FOUND", "TYPE_MISMATCH"]:
        print(f"  devId={dev_id} AF: [{category}] code={code} msg={msg[:100]}")
        results.append({"devId": dev_id, "code": code, "msg": msg[:100], "category": category})
    
    # If success, stop
    if code == "Success":
        print(f"\n  *** SUCCESS with devId={dev_id}! ***")
        print(f"  Full response: {json.dumps(j, ensure_ascii=False)[:300]}")
        break

# Also try with EDR type
print("\n=== Scan devId 1-50 with EDR type ===")
for dev_id in range(1, 51):
    body = {
        "reason": "AI block test",
        "timeType": "forever",
        "timeValue": 10,
        "timeUnit": "d",
        "name": "test_block",
        "blockIpRule": {"type": "SRC_IP", "mode": "in", "view": ["192.168.100.100"]},
        "devices": [{"devId": dev_id, "devType": "EDR"}],
    }
    status, j = api_post("/api/xdr/v1/responses/blockiprule/network", body)
    code = j.get("code", "?")
    msg = j.get("message", "")
    
    if "设备信息获取失败" not in msg and "联动设备类型校验失败" not in msg:
        print(f"  devId={dev_id} EDR: code={code} msg={msg[:100]}")
    
    if code == "Success":
        print(f"\n  *** SUCCESS with devId={dev_id} EDR! ***")
        break

# === Try STA type (since the alert came from STA device 206) ===
print("\n=== Try STA devType with various devId ===")
for dev_id in [206, 10, 1, 2, 3]:
    body = {
        "reason": "AI block test",
        "timeType": "forever",
        "timeValue": 10,
        "timeUnit": "d",
        "name": "test_block",
        "blockIpRule": {"type": "SRC_IP", "mode": "in", "view": ["192.168.100.100"]},
        "devices": [{"devId": dev_id, "devType": "STA"}],
    }
    status, j = api_post("/api/xdr/v1/responses/blockiprule/network", body)
    code = j.get("code", "?")
    msg = j.get("message", "")
    print(f"  devId={dev_id} STA: code={code} msg={msg[:100]}")

# === Try with different block IP (maybe the issue is the IP itself) ===
print("\n=== Try block with real alert IP (10.100.4.129) ===")
for dev_id in [1, 206, 10]:
    for dev_type in ["AF", "STA"]:
        body = {
            "reason": "AI block test",
            "timeType": "forever",
            "timeValue": 10,
            "timeUnit": "d",
            "name": "test_block",
            "blockIpRule": {"type": "SRC_IP", "mode": "in", "view": ["10.100.4.129"]},
            "devices": [{"devId": dev_id, "devType": dev_type}],
        }
        status, j = api_post("/api/xdr/v1/responses/blockiprule/network", body)
        code = j.get("code", "?")
        msg = j.get("message", "")
        if "设备信息获取失败" not in msg:
            print(f"  devId={dev_id} {dev_type} ip=10.100.4.129: code={code} msg={msg[:100]}")
        if code == "Success":
            print(f"\n  *** SUCCESS! ***")
            print(f"  Full: {json.dumps(j, ensure_ascii=False)[:300]}")
            break
