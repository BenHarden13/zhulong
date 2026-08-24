#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""真实平台数据全链路：XDR 内部查询拉真实告警 → SuperAgent(qwen3-32b) 研判 → 分级处置。

    python scripts/demo_real_triage.py [--n 3] [--hours 72]
"""
from __future__ import annotations

import argparse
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
from zhulong.xdr.demo_client import DemoXDRClient
from zhulong.xdr import fields as XDR_FIELDS
from zhulong.xdr.internal_api import InternalQuery
from zhulong.xdr.session import ConsoleSession


class RealAlertClient(DemoXDRClient):
    """以内部 SPL 查询为告警源的客户端（其余接口继承演示实现）。

    alert_proof 返回完整告警证据——字段透传由 fields.pass_through 统一管理，
    不在此硬编码字段名列表。
    """

    def __init__(self, iq: InternalQuery, alerts: list[dict]):
        super().__init__()
        self.iq = iq
        self._alerts = alerts

    def list_alerts(self, page=1, size=20, filters=None):
        return {"code": 0, "data": {"list": self._alerts[(page - 1) * size:page * size],
                                    "total": len(self._alerts)}}

    def alert_proof(self, uuid):
        for a in self._alerts:
            if a.get("uuid") == uuid:
                return XDR_FIELDS.pass_through(a)
        return {"code": 0, "data": {"uuid": uuid, "note": "无举证"}}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=3)
    ap.add_argument("--hours", type=int, default=72)
    a = ap.parse_args()
    cfg = load_config()

    banner = lambda t: print("\n" + "=" * 62 + f"\n  {t}\n" + "=" * 62)

    banner("① 登录平台，拉取真实告警（内部 SPL 查询通道）")
    sess = ConsoleSession(cfg.xdr.base_url, cfg.xdr.username, cfg.xdr.password)
    assert sess.login(), "平台登录失败"
    iq = InternalQuery(sess)
    raw = iq.alerts(hours=a.hours, size=a.n * 3)["list"]
    alerts = [InternalQuery.to_agent_alert(r) for r in raw][:a.n]
    print(f"    近 {a.hours}h 告警总数: {iq.alerts(hours=a.hours, size=1)['total']}，取 {len(alerts)} 条研判")
    for al in alerts:
        print(f"    - [{al['riskLevel']}] {al['name'][:40]} {al['srcIp']}→{al['dstIp']}")

    banner(f"② SuperAgent 研判（推理通道={cfg.llm.provider}）")
    client = RealAlertClient(iq, alerts)
    # auto 模式下无 OpenAI key 时，尝试平台内置 qwen3-32b（需会话登录）；
    # 若 fastgpt 也不可用，gateway 会报错——这里不再静默降级到 mock，
    # 因为真实研判需要真实模型能力。
    if cfg.llm.provider == "auto" and not cfg.llm.has_openai:
        if cfg.xdr.password:
            print(f"    未配置 OPENAI_API_KEY，回退到平台内置 qwen3-32b")
        else:
            print(f"    ⚠ 未配置 OPENAI_API_KEY 且无平台密码，内置通道可能不可用")
    llm = LLMGateway(cfg.llm, xdr_cfg=cfg.xdr)
    cards = CardStore(dirs=[os.path.join(os.path.dirname(__file__), "..", "zhulong",
                                         "knowledge", "seed_cards")])
    reg = build_registry(client, cards, allow_write=cfg.policy.allow_write)
    cot = CoTRecorder(path=cfg.policy.cot_log)
    agent = SuperAgent(cfg, llm, reg, ActionAuthority(client), cards=cards, recorder=cot)

    for alert in alerts:
        print(f"\n  ── {alert['name'][:44]}（{alert['riskLevel']}）")
        rep = agent.run(alert)
        v = rep.get("verdict", {})
        print(f"     结论 {v.get('conclusion')} | 置信 {v.get('confidence')} | "
              f"grounding={v.get('gates', {}).get('grounding')} rebutted={v.get('gates', {}).get('rebutted')}")
        print(f"     {str(v.get('reason', ''))[:100]}")
        for act in rep.get("actions", []):
            print(f"     处置 {act['action']}[{act['risk']}] → {act['decision']}")
    print(f"\n  CoT: {cfg.policy.cot_log} → web/cot.html 回放")


if __name__ == "__main__":
    main()
