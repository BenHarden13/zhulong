"""
1. Get full block rule detail (we have rule IDs from list)
2. Get correct alert UUID field
3. Re-try block IP with timeValue/timeUnit (I accidentally removed them)
4. Fix whitelist param format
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
        return r.status_code, {"raw": r.text[:300]}

# === Step 1: Get block rule detail ===
print("=== Block rule detail ===")
rule_id = "6a8d01e87e91364f64d272d3"
status, j = api_post("/api/xdr/v1/responses/blockiprule/detail", {"ruleId": rule_id})
print(f"  code={j.get('code', '?')} msg={j.get('message', '')[:80]}")
if j.get("data"):
    print(f"  Full detail: {json.dumps(j['data'], ensure_ascii=False, indent=2)[:800]}")

# === Step 2: Get full alert data to find UUID ===
print(f"\n=== Full alert data fields ===")
body_alerts = {
    "page": 1, "pageSize": 2,
    "startTimestamp": int(time.time()) - 1825 * 86400, "endTimestamp": int(time.time()),
    "timeField": "lastTime", "sortField": "lastTime", "sortOrder": "desc",
    "alertDealStatus": [], "productType": ["STA"], "severities": [],
}
status, j = api_post("/api/xdr/v1/alerts/list", body_alerts)
items = j.get("data", {}).get("item", [])
if items:
    alert = items[0]
    # Print all keys
    print(f"  Alert fields ({len(alert)} keys):")
    for k in sorted(alert.keys()):
        v = alert[k]
        if isinstance(v, str) and len(v) < 100:
            print(f"    {k}: {v}")
        elif isinstance(v, (int, float, bool)):
            print(f"    {k}: {v}")
        elif isinstance(v, list) and len(v) < 5:
            print(f"    {k}: {v}")
        elif v is None:
            print(f"    {k}: null")
        else:
            print(f"    {k}: ({type(v).__name__})")

# === Step 3: Block IP with ALL correct params ===
print(f"\n=== Block IP with all params ===")
body_block = {
    "reason": "AI block test",
    "timeType": "forever",
    "timeValue": 10,
    "timeUnit": "d",
    "name": "AI_block_final_test",
    "blockIpRule": {"type": "SRC_IP", "mode": "in", "view": ["192.168.100.100"]},
    "devices": [{"devId": 1, "devType": "AF"}],
}
status_b, j_b = api_post("/api/xdr/v1/responses/blockiprule/network", body_block)
print(f"  code={j_b.get('code', '?')}")
print(f"  message: {j_b.get('message', '')[:250]}")
if j_b.get("data"):
    print(f"  data: {json.dumps(j_b['data'], ensure_ascii=False)[:200]}")

# === Step 4: Try block IP with timeType=custom ===
print(f"\n=== Block IP with timeType=custom ===")
body_block2 = {
    "reason": "AI block test",
    "timeType": "custom",
    "timeValue": 1,
    "timeUnit": "h",
    "name": "AI_block_custom_test",
    "blockIpRule": {"type": "SRC_IP", "mode": "in", "view": ["192.168.100.100"]},
    "devices": [{"devId": 1, "devType": "AF"}],
}
status_b2, j_b2 = api_post("/api/xdr/v1/responses/blockiprule/network", body_block2)
print(f"  code={j_b2.get('code', '?')}")
print(f"  message: {j_b2.get('message', '')[:250]}")

# === Step 5: Fix whitelist - try with exact spec format ===
print(f"\n=== Whitelist with exact spec format ===")
body_wl = {
    "status": "enable",
    "isHostAll": False,
    "hostIp": ["192.168.100.200"],
    "name": "AI_whitelist_test",
    "reason": "AI whitelist test from ReAct agent",
    "isUnlimited": True,
    "timeRange": [int(time.time() * 1000), int((time.time() + 86400) * 1000)],
    "ruleList": [
        {"type": "srcIp", "mode": "in", "view": ["10.10.10.10"], "isIgnorecase": True}
    ],
    "threatSubTypeIds": ["-1"],
}
# Try with Content-Type already in headers (it is)
status_wl, j_wl = api_post("/api/xdr/v1/whitelists", body_wl)
print(f"  code={j_wl.get('code', '?')} msg={j_wl.get('message', '')[:150]}")

# Maybe the issue is the nested objects - try ensure_ascii with nested
print(f"\n=== Whitelist with simpler format ===")
body_wl2 = {
    "status": "enable",
    "isHostAll": False,
    "hostIp": ["192.168.100.200"],
    "name": "test",
    "reason": "test",
    "isUnlimited": True,
    "timeRange": [int(time.time() * 1000), int((time.time() + 86400) * 1000)],
    "ruleList": [{"type": "srcIp", "mode": "in", "view": ["10.10.10.10"], "isIgnorecase": True}],
    "threatSubTypeIds": ["-1"],
}
status_wl2, j_wl2 = api_post("/api/xdr/v1/whitelists", body_wl2)
print(f"  code={j_wl2.get('code', '?')} msg={j_wl2.get('message', '')[:150]}")

# === Step 6: Dealstatus with correct UUID format ===
print(f"\n=== Find correct alert UUID ===")
if items:
    # Try different UUID fields
    for uuid_field in ["uuid", "id", "alertId", "alertUuid", "_id", "alert_id"]:
        val = items[0].get(uuid_field, "")
        if val:
            print(f"  Found UUID in field '{uuid_field}': {val}")
            
            body_ds = {"uuIds": [val], "dealStatus": 2, "dealComment": "AI_triage_test"}
            status_ds, j_ds = api_post("/api/xdr/v1/alerts/dealstatus", body_ds)
            print(f"  dealstatus: code={j_ds.get('code', '?')} msg={j_ds.get('message', '')[:100]}")
            if j_ds.get("code") == "Success":
                print(f"  *** DEALSTATUS SUCCESS! ***")
                break
