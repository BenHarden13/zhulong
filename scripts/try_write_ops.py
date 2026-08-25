"""
devId=1 AF is the only valid linked device but gives extract error.
Let's get the full error message and try endpoint block with devId=1.
Also try other API write operations (alert dealstatus, whitelist).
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

# === Get full error from block IP network ===
print("=== Full error from block IP network ===")
body = {
    "reason": "AI block test",
    "timeType": "forever",
    "timeValue": 10,
    "timeUnit": "d",
    "name": "test_block",
    "blockIpRule": {"type": "SRC_IP", "mode": "in", "view": ["192.168.100.100"]},
    "devices": [{"devId": 1, "devType": "AF"}],
}
status, j = api_post("/api/xdr/v1/responses/blockiprule/network", body)
print(f"  Full response: {json.dumps(j, ensure_ascii=False)[:500]}")

# === Try endpoint block with devId=1 ===
print("\n=== Endpoint block with devId=1 ===")
for dev_type in ["EDR", "SAAS EDR", "EDR LITE", "SAAS EDR LITE", "AF"]:
    body_ep = {
        "reason": "AI block test",
        "timeType": "forever",
        "timeValue": 10,
        "timeUnit": "d",
        "name": "test_ep",
        "plugIpList": ["192.168.100.100"],
        "direction": "SRC_IP",
        "plugPort": ["any"],
        "devices": [{"devId": 1, "devType": dev_type}],
    }
    status, j = api_post("/api/xdr/v1/responses/blockiprule/endpoint", body_ep)
    print(f"  devId=1 {dev_type}: code={j.get('code', '?')} msg={j.get('message', '')[:100]}")

# === Try other write operations ===
print("\n=== Try alert dealstatus (mark alert as handled) ===")
# First get alert UUIDs
body_alerts = {
    "uuIds": [], "page": 1, "pageSize": 5,
    "startTimestamp": int(time.time()) - 1825 * 86400, "endTimestamp": int(time.time()),
    "timeField": "lastTime", "sortField": "lastTime", "sortOrder": "desc",
    "alertDealStatus": [], "productType": ["STA"],
    "severities": [], "accessDirections": [], "hostBranchId": [],
    "platformHostBranchIds": [], "threatDefines": [], "read": True,
    "hostAssetIds": [], "platformHostAssetIds": [], "srcIps": [], "dstIps": [],
}
status_a, j_a = api_post("/api/xdr/v1/alerts/list", body_alerts)
items = j_a.get("data", {}).get("item", [])
if items:
    uuid = items[0].get("uuid", "")
    print(f"  First alert UUID: {uuid}")
    
    # Check dealstatus spec
    with open("../_pdf_text/openapi_specs.json", "r", encoding="utf-8") as f:
        specs = json.load(f)
    for s in specs:
        if "dealstatus" in s.get("uri", "").lower() and "alert" in s.get("uri", "").lower():
            print(f"\n  API: {s['uri']} ({s['name']})")
            for p in s.get("request", []):
                pk = p.get("paramKey", "?")
                pv = p.get("paramValue", "?")
                nn = p.get("paramNotNull", "?")
                print(f"    {pk}: required={nn} default={pv}")
    
    # Try dealstatus
    for status_val in [1, 2, 3]:  # 1=待处置, 2=处置中, 3=处置完成
        body_ds = {"uuids": [uuid], "dealStatus": status_val, "dealMsg": "AI triage test"}
        status_ds, j_ds = api_post("/api/xdr/v1/alerts/dealstatus", body_ds)
        print(f"\n  dealStatus={status_val}: code={j_ds.get('code', '?')} msg={j_ds.get('message', '')[:80]}")
        if j_ds.get("code") == "Success":
            print(f"  *** ALERT DEALSTATUS SUCCESS! ***")
            print(f"  data: {json.dumps(j_ds.get('data', {}), ensure_ascii=False)[:200]}")
            break

# === Try whitelist add ===
print("\n=== Try whitelist add ===")
# Check whitelist spec
for s in specs:
    if s.get("uri") == "/api/xdr/v1/whitelists" and s.get("name") == "新增白名单":
        print(f"  API: {s['uri']} ({s['name']})")
        for p in s.get("request", []):
            pk = p.get("paramKey", "?")
            pv = p.get("paramValue", "?")
            nn = p.get("paramNotNull", "?")
            pn = p.get("paramName", "?")
            print(f"    {pk}: required={nn} default={pv} name={pn}")
        break

body_wl = {
    "status": "enable",
    "hostIp": ["192.168.100.200"],
    "name": "test_whitelist",
    "reason": "AI whitelist test",
}
status_wl, j_wl = api_post("/api/xdr/v1/whitelists", body_wl)
print(f"  Whitelist: code={j_wl.get('code', '?')} msg={j_wl.get('message', '')[:100]}")
if j_wl.get("data"):
    print(f"  data: {json.dumps(j_wl['data'], ensure_ascii=False)[:200]}")

# === Try isolate host ===
print("\n=== Try isolate host ===")
# Check isolate spec
for s in specs:
    if "isolate" in s.get("uri", "").lower() and "list" not in s.get("uri", "").lower():
        print(f"  API: {s['uri']} ({s['name']})")
        for p in s.get("request", []):
            pk = p.get("paramKey", "?")
            pv = p.get("paramValue", "?")
            nn = p.get("paramNotNull", "?")
            print(f"    {pk}: required={nn} default={pv}")
        break
