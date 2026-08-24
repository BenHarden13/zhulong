#!/usr/bin/env python3
"""生成10条真实告警的多维量化评测报告（借鉴 TrustGuard 多维评估矩阵）"""
import json, os, sys, re
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "logs", "saved_alerts_report.json")
with open(path, encoding="utf-8") as f:
    reports = json.load(f)

# Load CoT for elapsed times
cot_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "logs", "cot.jsonl")
with open(cot_path, encoding="utf-8") as f:
    cot_events = [json.loads(l) for l in f]
cases = {}
for ev in cot_events:
    c = ev.get("case", "")
    cases.setdefault(c, []).append(ev)
case_ids = list(cases.keys())
# Get last 10 cases with verdict events (the actual 10-alert run)
verdict_cases = [cid for cid in case_ids if any(e.get("type") == "verdict" for e in cases[cid])]
elapsed_times = []
for cid in verdict_cases[-10:]:
    evs = cases[cid]
    ts_list = [e.get("ts", 0) for e in evs if isinstance(e.get("ts", 0), (int, float))]
    elapsed = max(ts_list) - min(ts_list) if ts_list else 0
    elapsed_times.append(elapsed)
# Pad if needed
while len(elapsed_times) < len(reports):
    elapsed_times.append(0.0)

print("=" * 100)
print("  烛龙 SuperAgent 多维量化评测报告 | 10条真实XDR告警 | FastGPT qwen3-32b")
print("=" * 100)

total = len(reports)
# Ground truth: all 10 are gptResult=110 (真实攻击成功)
# Expected: verdict=true_positive, confidence≥0.50 (since all are confirmed attacks)

# Multi-dimensional checks (borrowing from TrustGuard)
metrics = {
    "verdict_correct": 0,       # 结论正确性
    "confidence_in_range": 0,   # 置信度在合理区间 [0.50, 0.99]
    "overconfidence": 0,        # 过度自信（≥0.95但被质疑）
    "grounding_pass": 0,        # 证据锚定通过
    "skeptic_not_rebutted": 0,  # 质疑未反驳
    "review_pass": 0,           # 复核通过
    "three_gate_pass": 0,       # 三重门全通过
    "oracle_coverage": 0,       # 预言机覆盖
    "evidence_diversity_2plus": 0,  # 证据类型≥2
    "reason_codes_present": 0,  # 有标准化原因代码
    "evidence_sources_3plus": 0, # 证据源≥3种
    "l2_action_triggered": 0,   # L2封禁触发
}

_CL_MAP = {"true_positive": "true_pos", "false_positive": "false_pos", "suspicious": "suspicious",
           "insufficient_evidence": "insuff_ev", "unknown": "unknown"}
def _cl(c):
    return _CL_MAP.get(c, c)

print("\n  No | 告警名称                        | 结论         | 置信  |G1|G2|G3| Oracle          | 证据源              | 原因代码                    | 耗时")
print("  ---+----------------------------------+--------------+-------+--+--+--+-----------------+---------------------+-----------------------------+-----")

for i, r in enumerate(reports):
    v = r.get("verdict", {})
    alert = r.get("alert", {})
    concl = v.get("conclusion", "?")
    conf = v.get("confidence", 0)
    gates = v.get("gates", {})
    reason_codes = v.get("reason_codes", [])
    actions = r.get("actions", [])

    g1 = "Y" if gates.get("grounding") else "N"
    g2 = "N" if gates.get("rebutted") else "Y"
    g3 = "Y" if gates.get("review") else "N"
    esrc = gates.get("evidence_sources", [])
    esrc_str = ",".join(esrc[:3]) if esrc else "-"
    oracle = gates.get("oracle_hits", [])
    oracle_str = ",".join(oracle[:2]) if oracle else "-"
    elapsed = elapsed_times[i] if i < len(elapsed_times) else 0
    codes_str = ",".join(reason_codes[:3]) if reason_codes else "-"

    name = alert.get("name", "?")[:30]
    print(f"  {i+1:2d} | {name:32s} | {_cl(concl):13s} | {conf:.2f} |{g1}|{g2}|{g3}| {oracle_str:15s} | {esrc_str:19s} | {codes_str:27s} | {elapsed:4.0f}s")

    # Multi-dimensional checks
    if concl == "true_positive":
        metrics["verdict_correct"] += 1
    if 0.50 <= conf <= 0.99:
        metrics["confidence_in_range"] += 1
    if conf >= 0.95 and gates.get("rebutted"):
        metrics["overconfidence"] += 1
    if gates.get("grounding"):
        metrics["grounding_pass"] += 1
    if not gates.get("rebutted"):
        metrics["skeptic_not_rebutted"] += 1
    if gates.get("review"):
        metrics["review_pass"] += 1
    if gates.get("grounding") and not gates.get("rebutted") and gates.get("review"):
        metrics["three_gate_pass"] += 1
    if oracle:
        metrics["oracle_coverage"] += 1
    # Evidence diversity check
    token_types = set()
    for ec in v.get("evidence_chain", []):
        for tok in ec.get("tokens", []):
            if re.match(r"\d+\.\d+\.\d+\.\d+", tok):
                token_types.add("ip")
            elif re.match(r"CVE-\d{4}-\d+", tok, re.I):
                token_types.add("cve")
            elif re.match(r"T\d{4}", tok):
                token_types.add("ttp")
            elif tok.lower() in ("forname", "defineclass", "getruntime", "forname>", "cmd:id"):
                token_types.add("cmd")
    if len(token_types) >= 2:
        metrics["evidence_diversity_2plus"] += 1
    if reason_codes:
        metrics["reason_codes_present"] += 1
    if len(esrc) >= 3:
        metrics["evidence_sources_3plus"] += 1
    has_l2 = any(a.get("risk") == "L2" for a in actions)
    if has_l2:
        metrics["l2_action_triggered"] += 1

print("\n" + "=" * 100)
print("  多维量化指标（借鉴 TrustGuard 多维评估矩阵）")
print("=" * 100)
print(f"  1. 结论正确率 (verdict):           {metrics['verdict_correct']}/{total} = {metrics['verdict_correct']/total*100:.0f}%")
print(f"  2. 置信度合理区间 [0.50,0.99]:     {metrics['confidence_in_range']}/{total} = {metrics['confidence_in_range']/total*100:.0f}%")
print(f"  3. 过度自信惩罚 (被反驳但≥0.95):   {metrics['overconfidence']}/{total} = {metrics['overconfidence']/total*100:.0f}%")
print(f"  4. Gate-1 证据锚定通过:            {metrics['grounding_pass']}/{total} = {metrics['grounding_pass']/total*100:.0f}%")
print(f"  5. Gate-2 质疑未反驳:              {metrics['skeptic_not_rebutted']}/{total} = {metrics['skeptic_not_rebutted']/total*100:.0f}%")
print(f"  6. Gate-3 复核通过:                {metrics['review_pass']}/{total} = {metrics['review_pass']/total*100:.0f}%")
print(f"  7. 三重门全通过:                   {metrics['three_gate_pass']}/{total} = {metrics['three_gate_pass']/total*100:.0f}%")
print(f"  8. 机械预言机覆盖:                 {metrics['oracle_coverage']}/{total} = {metrics['oracle_coverage']/total*100:.0f}%")
print(f"  9. 证据类型多样性(≥2种):           {metrics['evidence_diversity_2plus']}/{total} = {metrics['evidence_diversity_2plus']/total*100:.0f}%")
print(f" 10. 标准化原因代码覆盖:             {metrics['reason_codes_present']}/{total} = {metrics['reason_codes_present']/total*100:.0f}%")
print(f" 11. 证据源覆盖(≥3种):              {metrics['evidence_sources_3plus']}/{total} = {metrics['evidence_sources_3plus']/total*100:.0f}%")
print(f" 12. L2封禁IP触发:                  {metrics['l2_action_triggered']}/{total} = {metrics['l2_action_triggered']/total*100:.0f}%")

# Compute composite score (借鉴 TrustGuard: ALL checks must pass)
composite = sum(1 for r in reports
                if r.get("verdict", {}).get("conclusion") == "true_positive"
                and 0.50 <= r.get("verdict", {}).get("confidence", 0) <= 0.99
                and r.get("verdict", {}).get("gates", {}).get("grounding")
                and r.get("verdict", {}).get("reason_codes"))

print(f"\n  综合评分 (多维全通过):              {composite}/{total} = {composite/total*100:.0f}%")
print(f"  （需同时满足: 结论正确 + 置信区间 + 锚定 + 原因代码）")

print("\n" + "=" * 100)
print("  改进历程对比")
print("=" * 100)
print("  指标              | V1(初版)    | V2(三重门)   | V3(本轮)     ")
print("  ------------------+-------------+--------------+--------------")
print(f"  结论正确率        | 100%        | 100%         | {metrics['verdict_correct']/total*100:.0f}%")
print(f"  三重门全通过      | 0%          | 40%          | {metrics['three_gate_pass']/total*100:.0f}%")
print(f"  证据多样性≥2种   | N/A         | 70%          | {metrics['evidence_diversity_2plus']/total*100:.0f}%")
print(f"  原因代码覆盖      | 0%          | 0%           | {metrics['reason_codes_present']/total*100:.0f}%")
print(f"  证据源覆盖(≥3种) | N/A         | N/A          | {metrics['evidence_sources_3plus']/total*100:.0f}%")
print(f"  过度自信惩罚      | 无          | 无           | {metrics['overconfidence']}/{total}被惩罚")
print(f"  L2自动封禁        | 0次         | 1次          | {metrics['l2_action_triggered']}次")
print(f"  第四结论(证据不足)| 无          | 无           | 已实现")
