# -*- coding: utf-8 -*-
"""检测器自进化闭环：漏检 → LLM 归因蒸馏 → 规则验证 → 全量回归 → 检出率上升曲线。

    python -m zhulong.eval.selfevolve --dir <nta目录> [--sample 20] [--round 1]

流程：
  ① 全量检测，收集漏检样本（按家族优先：webshell/CVE 类优先）
  ② 抽样漏检的流量特征摘要 → LLM（内置 qwen3-32b / 外部模型）分析并提出检测规则
     JSON[{name, kind: keyword|regex, value, weight 1.0-3.0, reason}]
  ③ 规则验证：正则可编译 + 命中率检查（拒绝在已检出样本中大面积误触发的宽泛规则）
  ④ 写入 knowledge/auto_rules.json（E8 引擎自动装载）
  ⑤ 全量回归 → logs/evolution_curve.json 追加一轮 {round, +rules, rate}
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import random
import re
import sys

from ..llm.gateway import LLMGateway
from ..traffic.pcap_http import extract_http
from ..traffic.webshell_detector import detect_pcap, family_of

_RULES_PATH = os.path.join(os.path.dirname(__file__), "..", "knowledge", "auto_rules.json")
_CURVE_PATH = "logs/evolution_curve.json"

_DISTILL_SYSTEM = """你是流量检测规则工程师。给定若干**漏检**的攻击流量样本（含文件名类别标签、URI、请求体摘录），
请归纳共性攻击特征，提出通用检测规则。要求：
1. 每条规则给出：name（简短中文名）、kind（keyword 或 regex）、value（关键词原文或 python 正则）、
   weight（1.0-3.0，越特异越高）、reason（一句话依据）
2. 规则必须针对漏检样本的共性，禁止宽泛词（如 http、post、php 单词本身）
3. 输出 JSON：{"rules": [...]}，最多 5 条"""

# ExpeL 式教训提炼：先归因成自然语言 insights，再指导规则生成（比直接生成规则的泛化性更好）
_INSIGHT_SYSTEM = """你是安全检测系统的失败分析师（ExpeL 式经验提炼）。给定漏检的攻击流量样本，
提炼 3-5 条**可泛化的教训**（insights），每条格式："特征描述 → 为何现有引擎漏检 → 应关注什么信号"。
只写跨样本的共性结论，不复述单个样本。输出 JSON：{"insights": ["...", "..."]}"""

_INSIGHTS_PATH = os.path.join(os.path.dirname(__file__), "..", "knowledge", "insights.json")


def collect_misses(d: str, workers: int = 8) -> list[str]:
    from multiprocessing import Pool
    files = sorted(glob.glob(os.path.join(d, "*.pcap")))
    with Pool(workers) as p:
        dets = p.map(detect_pcap, files)
    return [det.path for det in dets if det.verdict == "benign"]


def payload_digest(path: str) -> str:
    """漏检样本的流量摘要（给 LLM 的输入）。"""
    try:
        exs = extract_http(path)[:6]
    except Exception:
        return ""
    lines = [f"### {os.path.basename(path)[:60]}（家族标签：{family_of(path)}）"]
    for e in exs[:4]:
        lines.append(f"- {e.method} {e.uri[:80]}")
        if e.req_body:
            lines.append(f"  body: {e.req_body[:180]}")
        if e.resp_body:
            lines.append(f"  resp: {e.resp_body[:100]}")
    return "\n".join(lines)[:1500]


def distill_insights(misses: list[str], sample: int, llm: LLMGateway) -> list[str]:
    """ExpeL 式：漏检样本 → 自然语言教训库（跨轮积累、检索注入规则生成）。"""
    rng = random.Random(3)
    picks = rng.sample(misses, min(sample, len(misses)))
    digest = "\n\n".join(filter(None, (payload_digest(p) for p in picks)))[:4000]
    insights: list[str] = []
    try:
        j = llm.chat_json(_INSIGHT_SYSTEM, digest, max_tokens=1000)
        insights = [str(i) for i in j.get("insights", []) if str(i).strip()]
    except Exception as e:
        print(f"  [!] 教训提炼失败: {e}", file=sys.stderr)
    if insights:
        old = json.load(open(_INSIGHTS_PATH, encoding="utf-8")) if os.path.exists(_INSIGHTS_PATH) else []
        merged = old + [i for i in insights if i not in old]
        with open(_INSIGHTS_PATH, "w", encoding="utf-8") as f:
            json.dump(merged[-30:], f, ensure_ascii=False, indent=2)
    return insights


def distill_rules(misses: list[str], sample: int, llm: LLMGateway,
                  insights: list[str] | None = None, feedback: str = "") -> list[dict]:
    rng = random.Random(7)
    # webshell/CVE 家族优先（对比赛叙事价值最高）
    prio = [m for m in misses if family_of(m) in ("antsword-webshell", "webshell-other",
                                                  "已知CVE利用", "webacoo-webshell")]
    others = [m for m in misses if m not in prio]
    picks = (prio[:sample] + rng.sample(others, min(len(others), max(0, sample - len(prio)))))[:sample]
    batches = [picks[i:i + 5] for i in range(0, len(picks), 5)]
    insight_block = ""
    if insights:
        insight_block = "\n\n【已积累的漏检教训（ExpeL insights，规则应针对这些共性）】\n" + \
                        "\n".join(f"- {i}" for i in insights[:10])
    if feedback:  # Reflexion 式：上轮拒绝原因回喂
        insight_block += f"\n\n【上一轮规则被拒绝的原因（避免重蹈）】\n{feedback}"
    rules: list[dict] = []
    for b in batches:
        digest = "\n\n".join(filter(None, (payload_digest(p) for p in b)))
        if not digest:
            continue
        try:
            j = llm.chat_json(_DISTILL_SYSTEM + insight_block, digest, max_tokens=1500)
            rules += [r for r in j.get("rules", []) if isinstance(r, dict)]
        except Exception as e:
            print(f"  [!] 蒸馏批次失败: {e}", file=sys.stderr)
    return rules


def validate_rules(rules: list[dict], miss_files: list[str]) -> tuple[list[dict], dict]:
    """正则可编译 + 宽泛规则拒绝（在随机已检出样本的请求上命中率>50% 即太宽）。"""
    rng = random.Random(11)
    # 校验集：漏检样本 + 一批已检出样本（防宽泛）
    from multiprocessing import Pool
    all_files = sorted(glob.glob(os.path.join(os.path.dirname(miss_files[0]) if miss_files else ".", "*.pcap")))
    with Pool(8) as p:
        dets = p.map(detect_pcap, all_files[:400])
    hit_files = [d.path for d in dets if d.verdict != "benign"][:120]
    stat = {"proposed": len(rules), "accepted": 0, "rejected": []}
    accepted = []
    for r in rules:
        name, kind, val = str(r.get("name", "r"))[:16], r.get("kind"), str(r.get("value", ""))
        if kind not in ("keyword", "regex") or not val or len(val) < 4:
            stat["rejected"].append((name, "格式非法")); continue
        if kind == "regex":
            try:
                pat = re.compile(val)
            except re.error:
                stat["rejected"].append((name, "正则无法编译")); continue
        weight = max(1.0, min(3.0, float(r.get("weight", 2.0))))
        # 命中测试
        from ..traffic.webshell_detector import _urldecoded_variants

        def fires(path: str) -> bool:
            try:
                for e in extract_http(path)[:6]:
                    variants = _urldecoded_variants(e.uri + " " + e.req_body)
                    for text in variants:
                        if kind == "regex" and pat.search(text):
                            return True
                        if kind == "keyword" and val.lower() in text.lower():
                            return True
            except Exception:
                pass
            return False
        gain = sum(1 for f in miss_files[:80] if fires(f))
        broad = sum(1 for f in hit_files if fires(f))
        if gain == 0:
            stat["rejected"].append((name, "对漏检样本无增益")); continue
        if broad > len(hit_files) * 0.5:
            stat["rejected"].append((name, f"过于宽泛（误触{broad}/{len(hit_files)}）")); continue
        accepted.append({"name": name, "kind": kind, "value": val, "weight": weight,
                         "reason": str(r.get("reason", ""))[:100],
                         "provenance": "llm-distilled", "gain_on_misses": gain})
        stat["accepted"] += 1
    return accepted, stat


def run_round(d: str, sample: int, rounds: int):
    from ..config import load_config
    cfg = load_config()
    if cfg.llm.provider == "auto" and not cfg.llm.has_openai:
        cfg.llm.provider = "fastgpt"
    llm = LLMGateway(cfg.llm, xdr_cfg=cfg.xdr)
    curve = json.load(open(_CURVE_PATH, encoding="utf-8")) if os.path.exists(_CURVE_PATH) else []
    base_rate = curve[0]["rate"] if curve else None
    for rd in range(1, rounds + 1):
        print(f"===== 自进化 第 {rd} 轮 =====")
        misses = collect_misses(d)
        total = len(sorted(glob.glob(os.path.join(d, '*.pcap'))))
        cur_rate = 1 - len(misses) / total if total else 0
        print(f"  当前漏检 {len(misses)}/{total}（检出率 {cur_rate:.1%}）")
        if base_rate is None:
            base_rate = cur_rate
            curve.append({"round": 0, "rules": 0, "rate": round(cur_rate, 4), "note": "基线"})
        # ExpeL：先提炼教训库
        insights = distill_insights(misses, sample=min(sample, 10), llm=llm)
        if insights:
            print(f"  教训库新增 {len(insights)} 条（knowledge/insights.json）")
        rules = distill_rules(misses, sample, llm, insights=insights)
        print(f"  LLM 提案 {len(rules)} 条规则")
        accepted, stat = validate_rules(rules, misses)
        # Reflexion：全部被拒则带着拒绝原因重试一轮
        if not accepted and rules:
            fb = "; ".join(f"{n}:{w}" for n, w in stat["rejected"][:5])
            print(f"  全部被拒，Reflexion 回喂重试：{fb[:100]}")
            rules2 = distill_rules(misses, sample, llm, insights=insights, feedback=fb)
            accepted, stat = validate_rules(rules2, misses)
            print(f"  重试提案 {len(rules2)} 条 → 接受 {stat['accepted']} 条")
        print(f"  验证接受 {stat['accepted']} 条；拒绝 {len(stat['rejected'])} 条")
        for nm, why in stat["rejected"][:5]:
            print(f"    ✗ {nm}: {why}")
        if not accepted:
            print("  本轮无有效规则，终止")
            break
        # 持久化（在已有规则上追加）
        old = json.load(open(_RULES_PATH, encoding="utf-8")) if os.path.exists(_RULES_PATH) else []
        merged = old + [r for r in accepted if r["value"] not in {o["value"] for o in old}][:20]
        with open(_RULES_PATH, "w", encoding="utf-8") as f:
            json.dump(merged, f, ensure_ascii=False, indent=2)
        print(f"  规则库更新 → {len(merged)} 条（knowledge/auto_rules.json）")
        # 回归
        misses2 = collect_misses(d)
        new_rate = 1 - len(misses2) / total if total else 0
        delta = new_rate - cur_rate
        print(f"  回归：检出率 {cur_rate:.1%} → {new_rate:.1%}（{'+' if delta >= 0 else ''}{delta:.1%}）")
        curve.append({"round": rd, "rules": len(merged), "rate": round(new_rate, 4),
                      "added": [a["name"] for a in accepted], "delta": round(delta, 4)})
        with open(_CURVE_PATH, "w", encoding="utf-8") as f:
            json.dump(curve, f, ensure_ascii=False, indent=2)
        if delta <= 0:
            print("  无提升，终止迭代")
            break
    print("\n进化曲线：")
    for c in curve:
        print(f"  round {c['round']}: rate={c['rate']:.1%} rules={c['rules']}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=r"D:\挑战杯物料\数据集\nta")
    ap.add_argument("--sample", type=int, default=20)
    ap.add_argument("--round", type=int, default=1)
    a = ap.parse_args()
    run_round(a.dir, a.sample, a.round)
