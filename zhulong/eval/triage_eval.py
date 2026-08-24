# -*- coding: utf-8 -*-
"""研判评测：降噪率/准确率/pass^k —— "别人演示，我们测量"的核心证据。

数据源：金标集（NTA 数据集回放产生的真实告警 + 人工标注 conclusion）
输出：混淆矩阵、降噪率、准确率、pass^k（k 次重放全对率，可靠性而非单次运气）

用法：
    python -m zhulong.eval.triage_eval --golden eval/golden.jsonl --runs 3
golden.jsonl 每行：{"alert": {...}, "label": "true_positive|false_positive"}
（回放造数与标注流程见 docs/03-测试文档.md 的 NTA 回放章节）
"""
from __future__ import annotations

import argparse
import json
from collections import Counter

from ..config import load_config
from ..core.actions import ActionAuthority
from ..core.cot import CoTRecorder
from ..core.controller import SuperAgent
from ..knowledge.cards import CardStore
from ..llm.gateway import LLMGateway
from ..tools import build_registry


def build_agent(cfg):
    if cfg.xdr.has_aksk:
        from ..xdr.client import XDRClient
        client = XDRClient(cfg)
    else:
        from ..xdr.demo_client import DemoXDRClient
        client = DemoXDRClient()
    llm = LLMGateway(cfg.llm, xdr_cfg=cfg.xdr)
    cards = CardStore()
    reg = build_registry(client, cards, allow_write=False)   # 评测期禁写
    return SuperAgent(cfg, llm, reg, ActionAuthority(client), cards=cards,
                      recorder=CoTRecorder(path="logs/eval_cot.jsonl"))


def run_once(agent, golden: list[dict]) -> list[dict]:
    out = []
    for g in golden:
        rep = agent.run(g["alert"])
        v = rep.get("verdict", {})
        out.append({"uuid": g["alert"].get("uuid"), "label": g["label"],
                    "pred": v.get("conclusion", "unknown"), "conf": v.get("confidence", 0.0),
                    "passed": v.get("passed", False)})
    return out


def metrics(rows: list[dict]) -> dict:
    cm = Counter((r["label"], r["pred"]) for r in rows)
    tp = sum(1 for r in rows if r["label"] == "true_positive" and r["pred"] == "true_positive")
    fp_silenced = sum(1 for r in rows if r["label"] == "true_positive" and r["pred"] == "false_positive")
    fp_correct = sum(1 for r in rows if r["label"] == "false_positive" and r["pred"] == "false_positive")
    n_fp_total = sum(1 for r in rows if r["label"] == "false_positive")
    acc = sum(1 for r in rows if r["label"] == r["pred"]) / max(1, len(rows))
    return {"confusion": {f"{a}->{b}": n for (a, b), n in cm.items()},
            "accuracy": round(acc, 4),
            "denoise_rate": round(fp_correct / n_fp_total, 4) if n_fp_total else None,
            "true_threat_miss silenced (漏杀)": fp_silenced,
            "verified_gate_pass_rate": round(sum(r["passed"] for r in rows) / max(1, len(rows)), 4)}


def pass_k(runs: list[list[dict]]) -> float:
    """tau-bench 式可靠性：k 次全对的样本占比。"""
    by_uuid = {}
    for run in runs:
        for r in run:
            by_uuid.setdefault(r["uuid"], []).append(r["pred"] == r["label"])
    if not by_uuid:
        return 0.0
    return round(sum(1 for v in by_uuid.values() if all(v)) / len(by_uuid), 4)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--golden", default="eval/golden.jsonl")
    ap.add_argument("--runs", type=int, default=1, help="重复次数（pass^k）")
    args = ap.parse_args()
    golden = [json.loads(l) for l in open(args.golden, encoding="utf-8") if l.strip()]
    agent = build_agent(load_config())
    runs = [run_once(agent, golden) for _ in range(args.runs)]
    report = {"n": len(golden), "runs": args.runs,
              "metrics_per_run": [metrics(r) for r in runs],
              "pass_k": pass_k(runs)}
    print(json.dumps(report, ensure_ascii=False, indent=2))
    with open("logs/eval_report.json", "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    main()
