# -*- coding: utf-8 -*-
"""CoT 证据链时间线记录器：把 SuperAgent 的每一步推理变成可回放、可审计的证据。

事件类型：
  perceive   感知（拉到告警/事件，原始字段摘要）
  plan       规划（本轮打算做什么、为什么）
  tool_call  工具调用（工具名/入参/结果摘要/新增事实数）
  fact       新增关键事实（含来源与证据片段）
  reasoning  推理（含模型 reasoning 摘要与知识卡命中）
  verdict    研判结论（三重校验门结果 + 证据链）
  action     处置（分级授权决策 + 执行结果 + 回滚句柄）
  relay      接力块
  stoploss   止损
输出 JSONL，web/cot.html 直接渲染成时间线（3 分钟演示视频的主画面素材）。
"""
from __future__ import annotations

import json
import os
import time
from typing import Any


class CoTRecorder:
    def __init__(self, path: str = "logs/cot.jsonl", case_id: str = ""):
        self.path = path
        self.case_id = case_id or f"case-{int(time.time())}"
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self._f = open(path, "a", encoding="utf-8")

    def emit(self, etype: str, **fields: Any) -> dict:
        ev = {"ts": round(time.time(), 3), "case": self.case_id, "type": etype, **fields}
        self._f.write(json.dumps(ev, ensure_ascii=False) + "\n")
        self._f.flush()
        return ev

    # 便捷方法
    def perceive(self, summary: str, **kw):       return self.emit("perceive", summary=summary, **kw)
    def plan(self, goal: str, steps: list[str], **kw): return self.emit("plan", goal=goal, steps=steps, **kw)
    def tool_call(self, tool: str, params: dict, result_summary: str, new_facts: int, **kw):
        return self.emit("tool_call", tool=tool, params=params,
                         result=result_summary, new_facts=new_facts, **kw)
    def fact(self, kind: str, key: str, source: str, evidence: str, **kw):
        return self.emit("fact", kind=kind, key=key, source=source, evidence=evidence[:200], **kw)
    def reasoning(self, thought: str, **kw):       return self.emit("reasoning", thought=thought, **kw)
    def verdict(self, verdict: dict, **kw):        return self.emit("verdict", **verdict, **kw)
    def action(self, action: str, decision: str, risk: str, confidence: float, **kw):
        return self.emit("action", action=action, decision=decision, risk=risk,
                         confidence=round(confidence, 3), **kw)
    def relay(self, relay_text: str, **kw):        return self.emit("relay", relay=relay_text, **kw)
    def stoploss(self, reason: str, **kw):         return self.emit("stoploss", reason=reason, **kw)

    def close(self):
        try:
            self._f.close()
        except Exception:
            pass
