# -*- coding: utf-8 -*-
"""RAG 检索评测：四档配置 A/B（纯BM25 / 纯向量 / 混合RRF / 卡片-only）× 金标 QA。

金标从 ATT&CK STIX 结构化数据确定性生成（非 LLM 自标注，零标签幻觉）：
  ① T-ID → 所属战术  ② T-ID → 缓解措施  ③ 技术名 → T-ID  ④ 中文场景 → 技术
指标：hit@1 / hit@3 / MRR（检索层，不需要 LLM；生成层评测见 triage/answer_eval）

    python -m zhulong.knowledge.rag_eval [--n 60]
"""
from __future__ import annotations

import argparse
import json
import os
import random

from .cards import CardStore
from .graph_attck import get_graph
from .hybrid import HybridIndex, build_default_index

_SEED_QA_ZH = [
    ("webshell 上传后的持久化行为对应哪些 ATT&CK 技术", "T1505.003"),
    ("加密 webshell 流量研判要点", "tp-webshell-encrypted"),
    ("蚁剑家族流量特征", "tp-webshell-encrypted"),
    ("扫描器误报的判定要点", "fp-scanner-sweep"),
    ("内鬼研判需要哪几跳证据", "attck-map-insider-chain"),
    ("lateral movement 横向移动技术", "T1021"),
    ("phishing 钓鱼技术", "T1566"),
    ("命令执行类技术", "T1059"),
]


def build_gold(n: int = 60) -> list[dict]:
    g = get_graph()
    rng = random.Random(42)
    tids = list(g.by_tid.keys())
    rng.shuffle(tids)
    gold = []
    for tid in tids[: n]:
        h = g.hops(tid)
        if h["tactics"]:
            gold.append({"q": f"{tid} 属于哪个战术阶段", "want": tid, "kind": "tid→tactic"})
        if h["mitigations"]:
            gold.append({"q": f"{tid} ({h['technique']['name']}) 有什么缓解措施", "want": tid,
                         "kind": "tid→mitigation"})
        name = h["technique"]["name"]
        if name:
            gold.append({"q": f"ATT&CK 技术 {name} 的编号是什么", "want": tid, "kind": "name→tid"})
    for q, want in _SEED_QA_ZH:
        gold.append({"q": q, "want": want, "kind": "zh-scenario"})
    return gold[:n + 10]


def evaluate(gold: list[dict], index: HybridIndex, mode: str, topk: int = 3) -> dict:
    hits1 = hits3 = mrr = 0
    for item in gold:
        if mode == "bm25":
            res = [i for i, _ in index.bm25(item["q"])][:topk]
        elif mode == "vector":
            res = [i for i, _ in index.vector(item["q"])][:topk]
        elif mode == "cards-only":
            docs = [d for d in index.docs if d.meta.get("kind") == "card"]
            sub = HybridIndex([{"id": d.id, "text": d.text, "meta": d.meta} for d in docs])
            res = [r["id"] for r in sub.search(item["q"], topk=topk)]
        else:  # hybrid（默认含重排与实体加权）
            res = [r["id"] for r in index.search(item["q"], topk=topk)]
        want = item["want"].lower()
        pos = next((i for i, cid in enumerate(res) if want in cid.lower()), None)
        if pos == 0:
            hits1 += 1
        if pos is not None and pos < topk:
            hits3 += 1
            mrr += 1.0 / (pos + 1)
    n = len(gold)
    return {"mode": mode, "n": n, "hit@1": round(hits1 / n, 4),
            "hit@3": round(hits3 / n, 4), "MRR": round(mrr / n, 4)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=60)
    a = ap.parse_args()
    cards = CardStore(dirs=[os.path.join(os.path.dirname(__file__), "seed_cards")])
    index = build_default_index(include_attck=True, cards=cards)
    print(f"索引文档 {len(index.docs)} 条（含 ATT&CK 图谱展开）")
    gold = build_gold(a.n)
    print(f"金标 QA {len(gold)} 条（源自 STIX 结构化数据 + 场景题）\n")
    results = [evaluate(gold, index, m)
               for m in ("bm25", "vector", "hybrid", "cards-only")]
    print(f"{'配置':<14}{'hit@1':>8}{'hit@3':>8}{'MRR':>8}")
    for r in results:
        print(f"{r['mode']:<14}{r['hit@1']:>8.1%}{r['hit@3']:>8.1%}{r['MRR']:>8.3f}")
    os.makedirs("logs", exist_ok=True)
    with open("logs/rag_eval.json", "w", encoding="utf-8") as f:
        json.dump({"gold_size": len(gold), "results": results}, f, ensure_ascii=False, indent=2)
    print("\n已写 logs/rag_eval.json")


if __name__ == "__main__":
    main()
