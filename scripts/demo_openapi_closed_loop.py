"""
SUCCESS: OpenAPI is working! Now:
1. Query real alerts (empty filters = 3 alerts found)
2. Block the attacker IP with correct POST params
3. Verify the full closed loop: alert → AI triage → block IP → verify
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

now = int(time.time())

def api_post(uri, body):
    url = B + uri
    payload = json.dumps(body, ensure_ascii=False)
    headers = sig.sign_headers("POST", url, params={}, payload=payload,
                              extra_headers={"Content-Type": "application/json"})
    r = session.post(url, headers=headers, data=payload, timeout=30)
    try:
        return r.status_code, r.json()
    except:
        return r.status_code, {"raw": r.text[:300]}

# === Step 1: Query real alerts ===
print("=" * 60)
print("STEP 1: Query real alerts via OpenAPI")
print("=" * 60)
body_alerts = {
    "uuIds": [], "page": 1, "pageSize": 10,
    "startTimestamp": now - 1825 * 86400, "endTimestamp": now,
    "timeField": "lastTime", "sortField": "lastTime", "sortOrder": "desc",
    "alertDealStatus": [], "productType": ["STA"],
    "severities": [],
    "accessDirections": [], "hostBranchId": [], "platformHostBranchIds": [],
    "threatDefines": [], "read": True, "hostAssetIds": [], "platformHostAssetIds": [],
    "srcIps": [], "dstIps": [],
}
status, j = api_post("/api/xdr/v1/alerts/list", body_alerts)
data = j.get("data", {})
total = data.get("total", 0)
items = data.get("item", data.get("list", []))
print(f"  Status: {status} | code: {j.get('code')} | total: {total}")
print(f"  Got {len(items) if isinstance(items, list) else 0} alerts\n")

alerts_for_triage = []
if isinstance(items, list):
    for i, a in enumerate(items[:5]):
        name = a.get("name", "?")
        src = a.get("srcIp", "?")
        dst = a.get("dstIp", "?")
        sev = a.get("severity", "?")
        uuid_val = a.get("uuid", "?")
        attck = a.get("attckTechnique", "?")
        attack_result = a.get("attackResult", "?")
        url_val = a.get("url", "?")
        print(f"  [{i+1}] {name[:55]}")
        print(f"      src={src} -> dst={dst} | sev={sev} | attck={attck} | result={attack_result}")
        alerts_for_triage.append({
            "alertName": name, "severity": sev, "srcIp": src, "dstIp": dst,
            "dstPort": a.get("dstPort", ""), "url": url_val,
            "attckTechnique": attck, "attackResult": attack_result,
            "description": str(a.get("description", ""))[:300],
            "requestHead": str(a.get("requestHead", ""))[:200],
            "uuid": uuid_val,
        })

# Save alerts
with open("logs/openapi_real_alerts.json", "w", encoding="utf-8") as f:
    json.dump(j, f, ensure_ascii=False, indent=2)

# === Step 2: Send first alert to deep workflow agent ===
print("\n" + "=" * 60)
print("STEP 2: AI triage via deep workflow agent")
print("=" * 60)

if alerts_for_triage:
    from zhulong.xdr.session import ConsoleSession
    s = ConsoleSession(cfg.xdr.base_url, cfg.xdr.username, cfg.xdr.password)
    s.login()
    h = s._h()
    h["Content-Type"] = "application/json"

    alert = alerts_for_triage[0]
    print(f"  Triaging: {alert['alertName'][:50]}")
    print(f"  Source IP: {alert['srcIp']}")

    APP_ID = "6a8be7f8fe546c5f33a3804f"
    DONE = chr(91) + "DONE" + chr(93)
    user_msg = "请研判以下XDR平台实时告警数据：\n\n```json\n" + json.dumps(alert, ensure_ascii=False, indent=2) + "\n```"

    start = time.time()
    resp = s.sess.post(B + "/apex/fastgpt/api/v1/chat/completions", headers=h, verify=False, timeout=300,
        json={"appId": APP_ID, "stream": True, "detail": True,
              "messages": [{"role": "user", "content": user_msg}]}, stream=True)

    content_parts = []
    for line in resp.iter_lines():
        if not line:
            continue
        if isinstance(line, bytes):
            line = line.decode("utf-8", errors="replace")
        if not line.startswith("data:"):
            continue
        payload_line = line[5:].strip()
        if payload_line == DONE or not payload_line:
            continue
        try:
            data = json.loads(payload_line)
            if "choices" in data:
                choice = (data.get("choices") or [{}])[0]
                delta = choice.get("delta", {})
                if delta.get("content"):
                    content_parts.append(delta["content"])
        except:
            pass

    elapsed = time.time() - start
    content = "".join(content_parts)
    print(f"  Result: {elapsed:.1f}s | {len(content)} chars")
    print(f"  Preview: {content[:200]}...")

# === Step 3: Block the attacker IP via OpenAPI ===
print("\n" + "=" * 60)
print("STEP 3: Block attacker IP via OpenAPI (REAL WRITE)")
print("=" * 60)

if alerts_for_triage:
    attacker_ip = alerts_for_triage[0].get("srcIp", "")
    if isinstance(attacker_ip, list):
        attacker_ip = attacker_ip[0] if attacker_ip else ""
    print(f"  Blocking: {attacker_ip}")

    # The error was "匹配实体不能为空" - we need to specify the entity to block
    # From spec: name, reason, timeType, timeValue, timeUnit, ip
    # Let's check all params from spec
    body_block = {
        "name": "烛龙AI研判_自动封禁_" + attacker_ip,
        "reason": "AI研判: " + alerts_for_triage[0].get("alertName", "")[:50],
        "timeType": "custom",
        "timeValue": 1,
        "timeUnit": "h",
        "ip": attacker_ip,
    }
    print(f"  Block body: {json.dumps(body_block, ensure_ascii=False)}")

    status_b, j_b = api_post("/api/xdr/v1/responses/blockiprule/network", body_block)
    print(f"  Status: {status_b} | code: {j_b.get('code')} | message: {j_b.get('message', '')}")
    print(f"  data: {json.dumps(j_b.get('data', {}), ensure_ascii=False)[:200]}")

    # If still "匹配实体不能为空", try with different param names
    if "匹配实体" in str(j_b.get("message", "")):
        print("\n  Trying different param structures...")
        # Maybe need "ipList" or "targetIp" or "matchEntity"
        for key_name in ["ipList", "targetIp", "matchEntity", "ipAddr", "dstIp", "srcIp"]:
            body_try = body_block.copy()
            del body_try["ip"]
            body_try[key_name] = attacker_ip
            status_t, j_t = api_post("/api/xdr/v1/responses/blockiprule/network", body_try)
            msg = j_t.get("message", "")
            print(f"    {key_name}: status={status_t} code={j_t.get('code', '?')} msg={msg[:60]}")
            if "匹配实体" not in msg and status_t == 200 and j_t.get("code") != "InternalError":
                print(f"    *** FOUND CORRECT PARAM: {key_name} ***")
                print(f"    Full response: {json.dumps(j_t, ensure_ascii=False)[:200]}")
                break

# === Step 4: Verify block rule was created ===
print("\n" + "=" * 60)
print("STEP 4: Verify block rule list")
print("=" * 60)
body_list = {
    "startTimestamp": now - 86400, "endTimestamp": now,
    "page": 1, "pageSize": 20,
    "status": ["block success", "block failed", "unblocked"],
}
status_l, j_l = api_post("/api/xdr/v1/responses/blockiprule/list", body_list)
data_l = j_l.get("data", {})
total_l = data_l.get("total", 0)
items_l = data_l.get("item", data_l.get("list", []))
print(f"  Status: {status_l} | code: {j_l.get('code')} | total: {total_l}")
if isinstance(items_l, list) and items_l:
    for r in items_l[:5]:
        print(f"    - ip={r.get('ip', '?')} | status={r.get('status', '?')} | reason={str(r.get('reason', ''))[:40]}")

# === Summary ===
print("\n" + "=" * 60)
print("CLOSED LOOP SUMMARY")
print("=" * 60)
print(f"  1. OpenAPI alerts/list: {total} alerts found")
print(f"  2. AI triage: {len(content)} chars report in {elapsed:.1f}s")
print(f"  3. Block IP: status={status_b}, message={j_b.get('message', '')}")
print(f"  4. Block list: {total_l} rules total")

# Save full results
with open("logs/openapi_closed_loop.json", "w", encoding="utf-8") as f:
    json.dump({
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "alerts_found": total,
        "alerts": alerts_for_triage,
        "triage_result": content if alerts_for_triage else "",
        "triage_time": elapsed if alerts_for_triage else 0,
        "block_status": status_b if alerts_for_triage else 0,
        "block_response": j_b if alerts_for_triage else {},
        "block_list_total": total_l,
    }, f, ensure_ascii=False, indent=2)
print(f"\n  Saved to logs/openapi_closed_loop.json")
