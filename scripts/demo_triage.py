#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""烛龙端到端演示：接入告警 → 取证 → 三重校验研判 → 分级处置 → CoT 时间线。

用法：
    cd zhulong && python scripts/demo_triage.py            # 离线演示数据（无需联动码）
    ZL_ALLOW_WRITE=1 python scripts/demo_triage.py         # 开启真实写通道（需联动码）
输出：控制台过程叙事 + logs/cot.jsonl（web/cot.html 可视化）+ logs/demo_report.json
"""
from __future__ import annotations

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


def banner(t):
    print("\n" + "=" * 62 + f"\n  {t}\n" + "=" * 62)


def main():
    cfg = load_config()
    banner(f"烛龙 SuperAgent 研判处置演示 | 写通道: {'开' if cfg.policy.allow_write else '关(dry-run)'}")

    # ---- 组件装配（与生产同一条装配线）----
    if cfg.xdr.has_aksk:
        from zhulong.xdr.client import XDRClient
        client = XDRClient(cfg)
        print("[+] 数据通道：联动码 AKSK 开放接口")
    else:
        from zhulong.xdr.demo_client import DemoXDRClient
        client = DemoXDRClient()
        print("[+] 数据通道：离线演示数据（配置 XDR_AUTH_CODE 切换真实平台）")

    if cfg.llm.provider == "auto" and not cfg.llm.has_openai:
        cfg.llm.provider = "mock"
        print("[!] 推理通道：未配置外部模型且平台通道不可用 → 确定性演示模式（mock）\n"
              "    真实研判请配置 OPENAI_API_KEY（或 ZL_LLM_PROVIDER=fastgpt 用内置 qwen3-32b）")
    llm = LLMGateway(cfg.llm, xdr_cfg=cfg.xdr)
    cards = CardStore(dirs=[os.path.join(os.path.dirname(__file__), "..", "zhulong",
                                         "knowledge", "seed_cards")])
    reg = build_registry(client, cards, allow_write=cfg.policy.allow_write)
    authority = ActionAuthority(client)
    cot = CoTRecorder(path=cfg.policy.cot_log)
    agent = SuperAgent(cfg, llm, reg, authority, cards=cards, recorder=cot)

    # ---- 拉告警（真实/演示统一走工具层）----
    banner("① 感知：拉取待研判告警")
    alerts = json.loads(reg.get("list_alerts").fn(page="1", size="10"))
    items = (alerts.get("data") or {}).get("list") or alerts.get("data") or []
    print(f"    拉到 {len(items)} 条告警")

    reports = []
    for alert in items:
        banner(f"② 研判：{alert.get('name')}（{alert.get('riskLevel')}）")
        report = agent.run(alert)
        v = report.get("verdict", {})
        print(f"    结论: {v.get('conclusion')}  置信: {v.get('confidence')}")
        print(f"    校验: {json.dumps(v.get('gates', {}), ensure_ascii=False)[:160]}")
        for a in report.get("actions", []):
            print(f"    处置: {a['action']}[{a['risk']}] → {a['decision']}")
        print("    " + report.get("relay", "").replace("\n", "\n    ")[:600])
        reports.append(report)

    # ---- 汇总 ----
    banner("③ 汇总")
    n_tp = sum(1 for r in reports if r["verdict"].get("conclusion") == "true_positive")
    n_fp = sum(1 for r in reports if r["verdict"].get("conclusion") == "false_positive")
    n_auto = sum(1 for r in reports for a in r.get("actions", []) if a["decision"] == "auto_executed")
    print(f"    真实威胁 {n_tp} | 误报降噪 {n_fp} | 自动处置动作 {n_auto}")
    print(f"    CoT 时间线: {cfg.policy.cot_log} → 用浏览器打开 web/cot.html 回放")
    os.makedirs("logs", exist_ok=True)
    with open("logs/demo_report.json", "w", encoding="utf-8") as f:
        json.dump(reports, f, ensure_ascii=False, indent=2)
    print("    报告已写 logs/demo_report.json")


if __name__ == "__main__":
    main()
