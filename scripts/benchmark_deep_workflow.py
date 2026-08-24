"""
Full benchmark: test the new deep workflow agent (6a8be7f8fe546c5f33a3804f)
against the 10 real XDR alerts dataset.
Measures: accuracy, latency, output quality, ATT&CK mapping coverage.
"""
import sys, os, json, time, re
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from zhulong.config import load_config
from zhulong.xdr.session import ConsoleSession

cfg = load_config()
s = ConsoleSession(cfg.xdr.base_url, cfg.xdr.username, cfg.xdr.password)
s.login()
B = cfg.xdr.base_url.rstrip("/")
h = s._h()
h["Content-Type"] = "application/json"

DONE = chr(91) + "DONE" + chr(93)

# Load saved alerts
with open('logs/saved_alerts_report.json', 'r', encoding='utf-8') as f:
    saved = json.load(f)

print(f"=== Benchmark: Deep Workflow Agent ===")
print(f"Dataset: {len(saved)} real XDR alerts")
print(f"Agent: 6a8be7f8fe546c5f33a3804f (三阶段深度工作流)")
print()

APP_ID = "6a8be7f8fe546c5f33a3804f"

results = []

for i, r in enumerate(saved):
    alert = r.get('alert', {})
    name = str(alert.get('name', '?'))[:50]
    
    # Build alert summary for the agent
    alert_summary = {
        'alertName': alert.get('name', ''),
        'severity': alert.get('severity', ''),
        'srcIp': alert.get('srcIp', ''),
        'dstIp': alert.get('dstIp', ''),
        'dstPort': alert.get('dstPort', ''),
        'url': alert.get('url', ''),
        'attckTechnique': alert.get('attckTechnique', ''),
        'attackResult': alert.get('attackResult', ''),
        'description': str(alert.get('description', ''))[:300],
        'requestHead': str(alert.get('requestHead', ''))[:200],
    }
    
    # Ground truth
    ground_truth_attck = alert.get('attckTechnique', '')
    ground_truth_severity = alert.get('severity', '')
    
    user_msg = "请研判以下XDR平台安全告警数据：\n\n```json\n" + json.dumps(alert_summary, ensure_ascii=False, indent=2) + "\n```"
    
    print(f"[{i+1}/{len(saved)}] {name[:50]}")
    print(f"  Ground truth: ATT&CK={ground_truth_attck} severity={ground_truth_severity}")
    
    start = time.time()
    try:
        resp = s.sess.post(B + "/apex/fastgpt/api/v1/chat/completions", headers=h, verify=False, timeout=300,
            json={"appId": APP_ID, "stream": True, "detail": True,
                  "messages": [{"role": "user", "content": user_msg}]}, stream=True)
        
        content_parts = []
        node_executions = []
        
        for line in resp.iter_lines():
            if not line:
                continue
            if isinstance(line, bytes):
                line = line.decode("utf-8", errors="replace")
            if not line.startswith("data:"):
                continue
            payload = line[5:].strip()
            if payload == DONE or payload == "":
                continue
            try:
                data = json.loads(payload)
                event = data.get("event", "")
                
                if event == "flowResponses":
                    fd = data.get("data", {})
                    node_executions.append({
                        "name": fd.get("nodeName", "?"),
                        "time": fd.get("runningTime", 0),
                        "tokens": fd.get("inputTokens", 0) + fd.get("outputTokens", 0)
                    })
                
                elif "choices" in data:
                    choice = (data.get("choices") or [{}])[0]
                    delta = choice.get("delta", {})
                    if delta.get("content"):
                        content_parts.append(delta["content"])
            except:
                pass
        
        elapsed = time.time() - start
        content = "".join(content_parts)
        
        # Quality metrics
        has_attack_analysis = any(kw in content for kw in ['攻击', '漏洞', '注入', '反序列化', 'RCE', '执行', '利用'])
        has_risk_assessment = any(kw in content for kw in ['风险', '高危', '严重', '中危', '低危', '评分'])
        has_attck = 'ATT&CK' in content or 'attck' in content.lower() or 'T1' in content
        has_remediation = any(kw in content for kw in ['处置', '阻断', '隔离', '封禁', '建议', '修复', '加固'])
        has_ioc = any(kw in content for kw in ['IOC', 'IP', '指标', '域名', '哈希', 'MD5'])
        has_table = '|' in content and '---' in content
        
        # Check if correct ATT&CK technique is mentioned
        attck_correct = ground_truth_attck in content if ground_truth_attck else False
        
        # Count sections
        sections = content.count('##') + content.count('# ')
        
        metrics = {
            'idx': i + 1,
            'name': name,
            'elapsed': round(elapsed, 1),
            'chars': len(content),
            'nodes': len(node_executions),
            'node_details': node_executions,
            'has_attack_analysis': has_attack_analysis,
            'has_risk_assessment': has_risk_assessment,
            'has_attck': has_attck,
            'attck_correct': attck_correct,
            'has_remediation': has_remediation,
            'has_ioc': has_ioc,
            'has_table': has_table,
            'sections': sections,
            'ground_truth_attck': ground_truth_attck,
            'ground_truth_severity': ground_truth_severity,
        }
        results.append(metrics)
        
        quality_score = sum([has_attack_analysis, has_risk_assessment, has_attck, has_remediation, has_ioc, has_table])
        
        print(f"  Result: {elapsed:.1f}s | {len(content)} chars | {len(node_executions)} nodes | quality={quality_score}/6")
        print(f"  attack={has_attack_analysis} risk={has_risk_assessment} attck={has_attck}({attck_correct}) remed={has_remediation} ioc={has_ioc} table={has_table}")
        
    except Exception as e:
        elapsed = time.time() - start
        print(f"  ERROR: {str(e)[:100]}")
        results.append({
            'idx': i + 1, 'name': name, 'elapsed': round(elapsed, 1), 'chars': 0,
            'error': str(e)[:200], 'nodes': 0,
            'has_attack_analysis': False, 'has_risk_assessment': False, 'has_attck': False,
            'attck_correct': False, 'has_remediation': False, 'has_ioc': False, 'has_table': False,
            'sections': 0, 'node_details': []
        })
    
    time.sleep(2)  # rate limit

# Summary
print(f"\n{'='*80}")
print(f"BENCHMARK SUMMARY")
print(f"{'='*80}")

total = len(results)
successful = [r for r in results if not r.get('error')]
errors = [r for r in results if r.get('error')]

print(f"\n1. EXECUTION")
print(f"  Total alerts: {total}")
print(f"  Successful: {len(successful)}")
print(f"  Errors: {len(errors)}")
if successful:
    avg_time = sum(r['elapsed'] for r in successful) / len(successful)
    avg_chars = sum(r['chars'] for r in successful) / len(successful)
    avg_nodes = sum(r.get('nodes', 0) for r in successful) / len(successful)
    print(f"  Avg latency: {avg_time:.1f}s/alert")
    print(f"  Avg output: {avg_chars:.0f} chars/alert")
    print(f"  Avg nodes executed: {avg_nodes:.1f}")

print(f"\n2. QUALITY METRICS (out of 6 dimensions)")
dims = ['has_attack_analysis', 'has_risk_assessment', 'has_attck', 'has_remediation', 'has_ioc', 'has_table']
dim_names = ['Attack Analysis', 'Risk Assessment', 'ATT&CK Mapping', 'Remediation', 'IOC List', 'Data Tables']
for dim, name in zip(dims, dim_names):
    count = sum(1 for r in successful if r.get(dim, False))
    print(f"  {name}: {count}/{len(successful)} ({count*100//len(successful) if successful else 0}%)")

print(f"\n3. ATT&CK ACCURACY")
attck_tests = [r for r in successful if r.get('ground_truth_attck')]
attck_correct = sum(1 for r in attck_tests if r.get('attck_correct'))
print(f"  Tested: {len(attck_tests)} alerts with known ATT&CK")
print(f"  Correct: {attck_correct}/{len(attck_tests)} ({attck_correct*100//len(attck_tests) if attck_tests else 0}%)")

print(f"\n4. OVERALL QUALITY SCORE")
if successful:
    for r in successful:
        r['quality_score'] = sum(r.get(d, False) for d in dims)
    avg_quality = sum(r['quality_score'] for r in successful) / len(successful)
    print(f"  Average quality: {avg_quality:.1f}/6 ({avg_quality/6*100:.0f}%)")
    full_score = sum(1 for r in successful if r['quality_score'] == 6)
    print(f"  Full score (6/6): {full_score}/{len(successful)} ({full_score*100//len(successful) if successful else 0}%)")

# Save results
with open('logs/benchmark_deep_workflow.json', 'w', encoding='utf-8') as f:
    json.dump(results, f, ensure_ascii=False, indent=2)
print(f"\nResults saved to logs/benchmark_deep_workflow.json")
