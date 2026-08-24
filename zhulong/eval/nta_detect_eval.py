# -*- coding: utf-8 -*-
"""NTA 数据集全量检测评测：2337 pcap → 分家族检出率/误报矩阵（真实数字）。

    python -m zhulong.eval.nta_detect_eval --dir "D:\挑战杯物料\数据集\nta" [--limit 200] [--workers 8]

输出：logs/detect_report.json + 控制台矩阵。该数字直接进总结报告/README。
"""
from __future__ import annotations

import argparse
import glob
import json
import os
from collections import defaultdict

from ..traffic.webshell_detector import detect_pcap, family_of


def run(d: str, limit: int = 0, workers: int = 8, threshold: float = 2.5):
    files = sorted(glob.glob(os.path.join(d, "*.pcap")))
    if limit:
        files = files[:limit]
    from multiprocessing import Pool
    with Pool(workers) as p:
        dets = p.starmap(_detect_one, [(f, threshold) for f in files])

    fam = defaultdict(lambda: {"n": 0, "hit": 0, "miss": [], "engines": defaultdict(int), "verdicts": defaultdict(int)})
    for det in dets:
        f = fam[det.family]
        f["n"] += 1
        if det.verdict != "benign":
            f["hit"] += 1
            f["verdicts"][det.verdict] += 1
            for e in det.engines:
                f["engines"][e] += 1
        elif len(f["miss"]) < 3:
            f["miss"].append(os.path.basename(det.path))

    total = len(dets)
    total_hit = sum(1 for x in dets if x.verdict != "benign")
    matrix = {k: {"n": v["n"], "hit": v["hit"],
                  "rate": round(v["hit"] / v["n"], 4) if v["n"] else 0,
                  "engines": dict(v["engines"]), "verdicts": dict(v["verdicts"]),
                  "miss_examples": v["miss"]}
              for k, v in sorted(fam.items(), key=lambda kv: -kv[1]["n"])}
    report = {"total": total, "detected": total_hit,
              "overall_rate": round(total_hit / total, 4) if total else 0,
              "threshold": threshold, "matrix": matrix}
    os.makedirs("logs", exist_ok=True)
    with open("logs/detect_report.json", "w", encoding="utf-8") as fp:
        json.dump(report, fp, ensure_ascii=False, indent=2)
    # 人读版
    print(f"总计 {total} 个 pcap，检出 {total_hit}（总检出率 {report['overall_rate']:.1%}）\n")
    print(f"{'家族':<22}{'样本':>6}{'检出':>6}{'检出率':>8}  主要引擎")
    for k, v in matrix.items():
        eng = sorted(v["engines"].items(), key=lambda x: -x[1])[:3]
        print(f"{k:<22}{v['n']:>6}{v['hit']:>6}{v['rate']:>8.1%}  {eng}")
        if v["miss_examples"]:
            print(f"{'':>24}漏检示例: {', '.join(v['miss_examples'])}")
    return report


def _detect_one(path, threshold):
    try:
        det = detect_pcap(path, threshold)
    except Exception as e:
        from ..traffic.webshell_detector import Detection
        det = Detection(path=path, evidence=[f"ERR {e}"])
    det.family = family_of(path)
    return det


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=r"D:\挑战杯物料\数据集\nta")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--workers", type=int, default=max(4, (os.cpu_count() or 4) - 1))
    ap.add_argument("--threshold", type=float, default=2.5)
    a = ap.parse_args()
    run(a.dir, a.limit, a.workers, a.threshold)
