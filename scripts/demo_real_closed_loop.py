"""
REAL closed-loop demo:
1. Query live alerts from XDR platform (internal SPL API)
2. Extract real alert data (handle originalValue/data array structure)
3. Send to deep workflow agent for LLM triage
4. Show structured report
5. Demonstrate the full: platform data → AI triage → action pipeline
"""
import sys, os, json, time, copy
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from zhulong.config import load_config
from zhulong.xdr.session import ConsoleSession

cfg = load_config()
s = ConsoleSession(cfg.xdr.base_url, cfg.xdr.username, cfg.xdr.password)
s.login()
B = cfg.xdr.base_url.rstrip("/")
h = s._h()
h["Content-Type"] = "application/json"


def cell(v, default=""):
    """Extract value from XDR cell structure: {originalValue: ...} or {data: [{originalValue: ...}]}"""
    if v is None:
        return default
    if isinstance(v, dict):
        if "originalValue" in v:
            return str(v["originalValue"])
        if "renderValue" in v:
            return str(v["renderValue"])
        if "data" in v and isinstance(v["data"], list) and v["data"]:
            return cell(v["data"][0])
        if "value" in v:
            return str(v["value"])
        if "count" in v:
            return str(v.get("count", 0))
        return default
    return str(v)


# === Step 1: Query real alerts ===
print("=" * 70)
print("STEP 1: Query live alerts from XDR platform")
print("=" * 70)

with open('logs/alert_query_body.json', 'r', encoding='utf-8') as f:
    template = json.load(f)

now = int(time.time())
body = copy.deepcopy(template)
body["spl"] = {"mappedSpl": "", "originalSpl": "", "extensionParams": "{}"}
body["globalCondition"]["time"]["begin"]["value"] = now - 90 * 86400
body["globalCondition"]["time"]["end"]["value"] = now
body["table"]["pageNum"] = 1
body["table"]["pageSize"] = 5

url = B + "/ngsoc/INCIDENT/api/v1/table/query/alertTableQueryHandler?viewRegionId=ffffffffffffffffffffffff&onlySelfPlatform=false"
r = s.sess.post(url, headers=h, json=body, verify=False, timeout=30)
j = r.json()
rows = ((j.get("data") or {}).get("data")) or []
print(f"  Got {len(rows)} live alerts from XDR platform\n")

parsed_alerts = []
for i, row in enumerate(rows):
    name = cell(row.get("name"))
    src = cell(row.get("srcIp"))
    dst = cell(row.get("dstIp"))
    sev_raw = cell(row.get("severity"))
    sev_map = {"4": "严重", "3": "高危", "2": "中危", "1": "低危"}
    sev = sev_map.get(sev_raw, sev_raw)
    uuid_val = cell(row.get("uuid"))
    attck = cell(row.get("attckTechnique"))
    gpt = cell(row.get("gptResult"))
    attack_result = cell(row.get("attackResult"))
    
    print(f"  [{i+1}] {name[:55]}")
    print(f"      src={src} → dst={dst} | 等级={sev} | ATT&CK={attck} | GPT={gpt} | 结果={attack_result}")
    
    parsed_alerts.append({
        "alertName": name,
        "severity": sev,
        "severity_raw": sev_raw,
        "srcIp": src,
        "dstIp": dst,
        "dstPort": cell(row.get("dstPort")),
        "uuid": uuid_val,
        "attckTechnique": attck,
        "gptResult": gpt,
        "attackResult": attack_result,
        "description": cell(row.get("description", {}))[:300],
        "requestHead": cell(row.get("requestHead", {}))[:200],
        "responseHead": cell(row.get("responseHead", {}))[:200],
        "url": cell(row.get("url", {})),
        "engineName": cell(row.get("engineName", {})),
    })

print(f"\n  Total: {len(parsed_alerts)} real alerts extracted\n")

# === Step 2: Send each alert to deep workflow agent ===
print("=" * 70)
print("STEP 2: AI triage via deep workflow agent (3-stage pipeline)")
print("=" * 70)

APP_ID = "6a8be7f8fe546c5f33a3804f"
DONE = chr(91) + "DONE" + chr(93)

triage_results = []
for i, alert in enumerate(parsed_alerts[:3]):  # triage first 3
    print(f"\n  [{i+1}/{len(parsed_alerts)}] Triaging: {alert['alertName'][:50]}")
    
    alert_input = {
        "alertName": alert["alertName"],
        "severity": alert["severity"],
        "srcIp": alert["srcIp"],
        "dstIp": alert["dstIp"],
        "dstPort": alert["dstPort"],
        "url": alert["url"],
        "attckTechnique": alert["attckTechnique"],
        "attackResult": alert["attackResult"],
        "description": alert["description"],
        "requestHead": alert["requestHead"],
    }
    
    user_msg = "请研判以下XDR平台实时告警数据：\n\n```json\n" + json.dumps(alert_input, ensure_ascii=False, indent=2) + "\n```"
    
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
        payload = line[5:].strip()
        if payload == DONE or not payload:
            continue
        try:
            data = json.loads(payload)
            if "choices" in data:
                choice = (data.get("choices") or [{}])[0]
                delta = choice.get("delta", {})
                if delta.get("content"):
                    content_parts.append(delta["content"])
        except:
            pass
    
    elapsed = time.time() - start
    content = "".join(content_parts)
    
    # Quality check
    has_attck = "T1" in content
    has_risk = any(kw in content for kw in ["风险", "高危", "严重", "中危"])
    has_action = any(kw in content for kw in ["处置", "阻断", "封禁", "隔离", "建议"])
    has_table = "|" in content and "---" in content
    
    quality = sum([has_attck, has_risk, has_action, has_table])
    
    print(f"    Result: {elapsed:.1f}s | {len(content)} chars | quality={quality}/4")
    print(f"    ATT&CK={has_attck} Risk={has_risk} Action={has_action} Table={has_table}")
    
    triage_results.append({
        "alert": alert_input,
        "result": content,
        "elapsed": round(elapsed, 1),
        "chars": len(content),
        "quality": quality,
    })

# === Summary ===
print("\n" + "=" * 70)
print("CLOSED-LOOP DEMO COMPLETE")
print("=" * 70)
print(f"\n  Pipeline: XDR Platform → Internal API → Alert Extraction")
print(f"           → Deep Workflow Agent (3-stage LLM triage)")
print(f"           → Structured Report Output")
print(f"\n  Alerts queried: {len(parsed_alerts)}")
print(f"  Alerts triaged: {len(triage_results)}")
print(f"  Total time: {sum(r['elapsed'] for r in triage_results):.1f}s")
print(f"  Avg per alert: {sum(r['elapsed'] for r in triage_results)/len(triage_results):.1f}s")
print(f"  Avg output: {sum(r['chars'] for r in triage_results)//len(triage_results)} chars")

# Save
with open('logs/real_closed_loop_results.json', 'w', encoding='utf-8') as f:
    json.dump({
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "alerts_queried": len(parsed_alerts),
        "alerts_triaged": len(triage_results),
        "results": triage_results,
    }, f, ensure_ascii=False, indent=2)
print(f"\n  Results saved to logs/real_closed_loop_results.json")
