#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""全链路演示：真实 pcap → 烛龙流量检测引擎 → 告警 → SuperAgent 研判（真实平台 qwen3-32b）。

    python scripts/demo_traffic_triage.py [--n 3] [--dir 数据集目录]

链路：NTA pcap 检测出证据 → 生成 DSP 风格告警 → 告警+证据注入 SuperAgent 黑板 →
ReAct 调查 → 三重校验（证据锚定用真实检测证据）→ 分级处置建议 → CoT 时间线落盘。
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zhulong.config import load_config
from zhulong.core.actions import ActionAuthority
from zhulong.core.cot import CoTRecorder
from zhulong.core.controller import SuperAgent
from zhulong.knowledge.cards import CardStore
from zhulong.llm.gateway import LLMGateway
from zhulong.tools import build_registry
from zhulong.traffic.webshell_detector import detect_pcap
from zhulong.xdr.demo_client import DemoXDRClient


class TrafficAlertClient(DemoXDRClient):
    """把流量检测结果伪装成 XDR 告警源：list_alerts/alert_proof 返回检测证据。"""

    def __init__(self, detections):
        super().__init__()
        self.dets = detections
        self._by_uuid = {a["uuid"]: d for d, a in
                         [(d, d.to_alert()) for d in detections]}

    def list_alerts(self, page=1, size=20, filters=None):
        alerts = [d.to_alert() for d in self.dets]
        return {"code": 0, "data": {"list": alerts, "total": len(alerts)}}

    def alert_proof(self, uuid):
        d = self._by_uuid.get(uuid)
        if d:
            return {"code": 0, "data": {
                "uuid": uuid, "family": d.path.rsplit("/", 1)[-1],
                "engines": d.engines, "score": d.score, "confidence": d.confidence,
                "evidence": d.evidence, "exchanges": d.exchanges}}
        return {"code": 0, "data": {"uuid": uuid, "note": "无举证"}}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=3, help="取前 N 个命中样本")
    ap.add_argument("--dir", default=r"D:\挑战杯物料\数据集\nta")
    a = ap.parse_args()

    cfg = load_config()

    # ---- ① 真实 pcap 检测 ----
    print("=" * 62, "\n  ① 烛龙流量检测引擎 · 扫描真实 pcap\n" + "=" * 62)
    picks = ["antsword_php_Base64_hunxiao", "antsword_php_rot13", "Webacoo"]
    files = []
    for kw in picks:
        m = glob.glob(os.path.join(a.dir, f"*{kw}*.pcap"))
        files += m[:1]
    dets = []
    for f in files:
        d = detect_pcap(f)
        d.family = d.path
        print(f"  {os.path.basename(f)[:48]:<50} → {d.verdict:<12} score={d.score:<5} {d.engines}")
        if d.verdict != "benign":
            dets.append(d)
    if not dets:
        print("  未检出，退出")
        return

    # ---- ② SuperAgent 研判（真实平台 qwen3-32b）----
    print("\n" + "=" * 62 + f"\n  ② SuperAgent 研判 · 推理通道={cfg.llm.provider}\n" + "=" * 62)
    client = TrafficAlertClient(dets)
    llm = LLMGateway(cfg.llm, xdr_cfg=cfg.xdr)
    cards = CardStore(dirs=[os.path.join(os.path.dirname(__file__), "..", "zhulong",
                                         "knowledge", "seed_cards")])
    reg = build_registry(client, cards, allow_write=False)
    cot = CoTRecorder(path=cfg.policy.cot_log)
    agent = SuperAgent(cfg, llm, reg, ActionAuthority(client), cards=cards, recorder=cot)

    alerts = client.list_alerts()["data"]["list"]
    for alert in alerts:
        print(f"\n  ── 研判 {alert['name'][:46]} ({alert['riskLevel']})")
        rep = agent.run(alert)
        v = rep.get("verdict", {})
        print(f"     结论 {v.get('conclusion')} | 置信 {v.get('confidence')} | "
              f"grounding={v.get('gates', {}).get('grounding')} rebutted={v.get('gates', {}).get('rebutted')}")
        print(f"     {v.get('reason', '')[:110]}")
        for act in rep.get("actions", []):
            print(f"     处置 {act['action']}[{act['risk']}] → {act['decision']}")
    print(f"\n  CoT: {cfg.policy.cot_log} → web/cot.html 回放")


if __name__ == "__main__":
    main()
