#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""用本地保存的10条真实XDR告警跑完整研判链路，展示三重门+分级处置效果。

用法：python scripts/demo_saved_alerts.py [--n 3] [--mock]
"""
from __future__ import annotations
import argparse, json, os, sys, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
# 修复Windows控制台编码
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

from zhulong.config import load_config
from zhulong.core.actions import ActionAuthority
from zhulong.core.cot import CoTRecorder
from zhulong.core.controller import SuperAgent
from zhulong.knowledge.cards import CardStore
from zhulong.llm.gateway import LLMGateway
from zhulong.tools import build_registry
from zhulong.xdr.demo_client import DemoXDRClient
from zhulong.xdr import fields as XDR_FIELDS


def load_saved_alerts(path: str) -> list[dict]:
    """从 real_alerts.json 加载真实告警，用 fields.to_agent_alert 统一解包。"""
    with open(path, encoding="utf-8") as f:
        raw = json.load(f)
    inner = raw["data"]["data"]
    alerts = []
    for r in inner:
        alert = XDR_FIELDS.to_agent_alert(r)
        alerts.append(alert)
    return alerts


class SavedAlertClient(DemoXDRClient):
    """用保存的告警作为数据源；alert_proof 返回完整证据（字段透传）。"""

    def __init__(self, raw_alerts: list[dict]):
        super().__init__()
        self._raw = raw_alerts
        self._agent = [XDR_FIELDS.to_agent_alert(r) for r in raw_alerts]

    def list_alerts(self, page=1, size=20, filters=None):
        data = self._agent[(page - 1) * size:page * size]
        return {"code": 0, "data": {"list": data, "total": len(self._agent)}}

    def alert_proof(self, uuid):
        for r in self._raw:
            alert = XDR_FIELDS.to_agent_alert(r)
            if alert.get("uuid") == uuid or r.get("uuid") == uuid:
                return XDR_FIELDS.pass_through(r)
        return {"code": 0, "data": {"uuid": uuid, "note": "无举证"}}

    def incident_entities(self, uuid, kind="ip"):
        return {"code": 0, "data": {"list": []}}

    def incident_proof(self, uuid):
        return {"code": 0, "data": {"storyline": "（离线数据，无事件故事线）"}}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=3, help="处理几条告警")
    ap.add_argument("--mock", action="store_true", help="强制用mock LLM")
    ap.add_argument("--all", action="store_true", help="处理全部10条")
    a = ap.parse_args()

    cfg = load_config()
    if a.mock:
        cfg.llm.provider = "mock"

    banner = lambda t: print("\n" + "=" * 70 + f"\n  {t}\n" + "=" * 70)

    # ---- 加载真实告警 ----
    alert_path = os.path.join(os.path.dirname(__file__), "..", "logs", "real_alerts.json")
    raw_alerts = json.load(open(alert_path, encoding="utf-8"))["data"]["data"]
    n = len(raw_alerts) if a.all else min(a.n, len(raw_alerts))
    banner(f"加载 {n}/{len(raw_alerts)} 条真实XDR告警（平台: {cfg.xdr.base_url}）")

    client = SavedAlertClient(raw_alerts[:n])
    alerts = client.list_alerts(size=n)["data"]["list"]
    for i, al in enumerate(alerts):
        name = al.get("name", "")[:46]
        src = al.get("srcIp", "")
        dst = al.get("dstIp", "")
        risk = al.get("riskLevel", "")
        gpt = al.get("gptResult", "")
        print(f"  [{i+1}] [{risk}] {name}")
        print(f"      {src} -> {dst}  GPT研判={gpt}")

    # ---- 装配组件 ----
    banner(f"SuperAgent 研判 | 推理通道: {cfg.llm.provider}")
    llm = LLMGateway(cfg.llm, xdr_cfg=cfg.xdr)
    cards = CardStore(dirs=[os.path.join(os.path.dirname(__file__), "..",
                                         "zhulong", "knowledge", "seed_cards")])
    reg = build_registry(client, cards, allow_write=cfg.policy.allow_write)
    cot = CoTRecorder(path=cfg.policy.cot_log)
    agent = SuperAgent(cfg, llm, reg, ActionAuthority(client), cards=cards, recorder=cot)

    # ---- 逐条研判 ----
    reports = []
    for i, alert in enumerate(alerts):
        name = alert.get("name", "")[:44]
        risk = alert.get("riskLevel", "")
        banner(f"[{i+1}/{n}] 研判: {name}（{risk}）")
        t0 = time.time()
        try:
            rep = agent.run(alert)
            elapsed = time.time() - t0
            v = rep.get("verdict", {})
            gates = v.get("gates", {})
            print(f"  结论: {v.get('conclusion')}")
            print(f"  置信: {v.get('confidence')}")
            print(f"  三重门: grounding={gates.get('grounding')} rebutted={gates.get('rebutted')} review={gates.get('review')}")
            # 原因代码（新增）
            rcs = v.get("reason_codes", [])
            if rcs:
                print(f"  原因代码: {', '.join(rcs)}")
            # 证据源（新增）
            esrc = gates.get("evidence_sources", [])
            if esrc:
                print(f"  证据源: {', '.join(esrc)}")
            print(f"  理由: {str(v.get('reason', ''))[:120]}")
            # 证据链
            chain = v.get("evidence_chain", [])
            if chain:
                print(f"  证据链 ({len(chain)} 条):")
                for c in chain[:4]:
                    claim = c.get("claim", "")[:60]
                    toks = c.get("tokens", [])
                    hit = c.get("hit", False)
                    print(f"    [{'Y' if hit else 'N'}] {claim}")
                    if toks:
                        print(f"        tokens: {toks[:5]}")
            # 处置动作
            for act in rep.get("actions", []):
                print(f"  处置: {act['action']}[{act['risk']}] -> {act['decision']}")
            print(f"  耗时: {elapsed:.1f}s")
            # relay
            relay = rep.get("relay", "")
            if relay:
                print(f"  接力: {relay[:200]}")
            reports.append(rep)
        except Exception as e:
            elapsed = time.time() - t0
            print(f"  [ERR] exception: {e}")
            import traceback
            traceback.print_exc()
            reports.append({"error": str(e), "alert": name})

    # ---- 汇总 ----
    banner("汇总")
    n_tp = sum(1 for r in reports if r.get("verdict", {}).get("conclusion") == "true_positive")
    n_fp = sum(1 for r in reports if r.get("verdict", {}).get("conclusion") == "false_positive")
    n_susp = sum(1 for r in reports if r.get("verdict", {}).get("conclusion") == "suspicious")
    n_insuff = sum(1 for r in reports if r.get("verdict", {}).get("conclusion") == "insufficient_evidence")
    n_err = sum(1 for r in reports if "error" in r)
    n_ground = sum(1 for r in reports if r.get("verdict", {}).get("gates", {}).get("grounding"))
    n_pass = sum(1 for r in reports if r.get("verdict", {}).get("passed"))
    print(f"  真实威胁: {n_tp}  误报: {n_fp}  可疑: {n_susp}  证据不足: {n_insuff}  异常: {n_err}")
    print(f"  grounding通过: {n_ground}/{n}")
    print(f"  三重门全通过: {n_pass}/{n}")
    print(f"  CoT时间线: {cfg.policy.cot_log}")

    # 保存报告
    os.makedirs("logs", exist_ok=True)
    out = "logs/saved_alerts_report.json"
    with open(out, "w", encoding="utf-8") as f:
        json.dump(reports, f, ensure_ascii=False, indent=2)
    print(f"  报告已写: {out}")


if __name__ == "__main__":
    main()
