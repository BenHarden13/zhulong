# -*- coding: utf-8 -*-
"""NTA 数据集回放编排：造出真实告警（评测与演示的弹药库）。

数据集：`D:\挑战杯物料\数据集\测评中心基线样本nta.zip`（263MB，2337 pcap，
含蚁剑全编码家族/Webacoo/未授权访问/Confluence 等，目录名即类别标签）。

回放通道（STA 控制台，手动/半自动）：
  1. STA 开「一键 POC 模式」（系统设置→安全策略）保证最全检测
  2. 系统维护→包回放→导入 pcap/zip（≤500MB、≤200 个/次；回放数据不发物理网络）
  3. XDR 告警列表按时间窗收割 → 本脚本导出为金标/评测输入

本脚本负责步骤 3 与标签映射（按 pcap 文件名类别回填 label），
并生成 eval/golden.jsonl 供 triage_eval.py 消费。
"""
from __future__ import annotations

import argparse
import json
import os
import re

# 类别 → 金标结论映射（可按回放实测扩展）
_RULES = [
    (re.compile(r"antsword|webshell|webacoo|内存马", re.I), "true_positive"),
    (re.compile(r"未授权|unauth|confluence|RCE|反序列化", re.I), "true_positive"),
    (re.compile(r"扫描|scan|探测", re.I), "false_positive"),
]


def label_for(pcap_name: str) -> str:
    for pat, lab in _RULES:
        if pat.search(pcap_name):
            return lab
    return "suspicious"


def build_golden(alerts_json: str, pcap_dir: str, out: str):
    """alerts_json：XDR 告警导出（OpenAPI alerts/list 的 data.list 数组）；
    pcap_dir：解压后的数据集目录，用于按文件名类别回填标签。"""
    alerts = json.load(open(alerts_json, encoding="utf-8"))
    name2label = {}
    for root, _dirs, files in os.walk(pcap_dir):
        for fn in files:
            if fn.endswith((".pcap", ".pcapng", ".cap", ".json.pcap")):
                name2label[fn] = label_for(fn)
    rows = []
    for a in alerts:
        desc = " ".join(str(a.get(k, "")) for k in ("name", "description", "srcIp"))
        lab = next((v for k, v in name2label.items() if k.split(".")[0][:12] in desc), None)
        rows.append({"alert": a, "label": lab or label_for(desc)})
    with open(out, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"golden 写入 {out}（{len(rows)} 条；标签分布 "
          f"{ {l: sum(1 for r in rows if r['label'] == l) for l in set(r['label'] for r in rows)} }）")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--alerts", required=True, help="XDR 告警导出 JSON 文件")
    ap.add_argument("--pcap-dir", default=r"D:\挑战杯物料\数据集")
    ap.add_argument("--out", default="eval/golden.jsonl")
    a = ap.parse_args()
    build_golden(a.alerts, a.pcap_dir, a.out)
