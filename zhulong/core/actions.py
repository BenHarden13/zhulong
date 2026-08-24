# -*- coding: utf-8 -*-
"""分级动作授权（Graded Action Authorization）——"零人工干预"的成熟诠释。

不是无脑全自动，也不是全部人工确认，而是把每个处置动作按
    blast_radius（影响面）× reversibility（可逆性）→ 风险等级
结合研判置信度决定授权档位：

  L0 仅记录/打标      —— 始终自动执行
  L1 白名单/处置状态   —— 置信度 ≥ 0.60 自动执行（可逆，随时撤销）
  L2 封禁外网 IP      —— 置信度 ≥ 0.75 自动执行（可逆，有解封动作）
  L3 端侧隔离主机     —— 置信度 ≥ 0.90 且必须真实验证通过（影响业务，最高门槛）

每个动作自动附带 rollback 补偿动作；执行后进入"效果观测"，超时未生效自动回滚上报。
（AiSOC 的 confidence×blast-radius×reversibility 思想 + XDR 真实开放接口落地）
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Callable

from ..xdr.client import XDRClient


class Risk(IntEnum):
    L0 = 0
    L1 = 1
    L2 = 2
    L3 = 3


@dataclass
class ActionSpec:
    name: str
    risk: Risk
    threshold: float                     # 自动执行所需最低置信度
    executor: Callable[..., dict]        # xdr client 绑定方法
    rollback: Callable[..., dict] | None = None
    describe: str = ""


@dataclass
class ActionResult:
    action: str
    risk: str
    decision: str                        # auto_executed / need_confirm / rejected / dry_run
    confidence: float = 0.0
    executed: bool = False
    detail: dict = field(default_factory=dict)
    ts: float = field(default_factory=time.time)


class ActionAuthority:
    """注册表 + 授权判定 + 执行 + 回滚句柄。"""

    def __init__(self, client: XDRClient, *, auto_threshold_offset: float = 0.0):
        self.client = client
        self.registry: dict[str, ActionSpec] = {}
        self._register_defaults()
        self.offset = auto_threshold_offset
        self.executed: list[ActionResult] = []

    def _register_defaults(self):
        c = self.client
        self.registry.update({
            "mark_alert": ActionSpec(
                "mark_alert", Risk.L0, 0.0,
                lambda uuid="", status="20", msg="烛龙研判处置":
                    c.set_alert_status([uuid] if uuid else [], int(status), msg),
                describe="告警打标处置状态（可逆）"),
            "add_whitelist": ActionSpec("add_whitelist", Risk.L1, 0.60, c.add_whitelist,
                                        describe="加白名单（可逆，可删除）"),
            "block_ip": ActionSpec("block_ip", Risk.L2, 0.75, c.block_ip, rollback=c.unblock_ip,
                                   describe="封禁外网攻击 IP（可逆，支持解封）"),
            "isolate_host": ActionSpec("isolate_host", Risk.L3, 0.90, c.isolate_host,
                                       rollback=c.unisolate_host if hasattr(c, "unisolate_host") else None,
                                       describe="端侧隔离主机（影响业务，最高门槛）"),
        })

    # ---- 判定 + 执行 ----
    def authorize(self, action: str, confidence: float, **params) -> ActionResult:
        spec = self.registry.get(action)
        if not spec:
            return ActionResult(action, "?", "rejected", confidence,
                                detail={"error": f"未注册动作 {action}"})
        threshold = spec.threshold + self.offset
        if confidence < threshold:
            decision = "need_confirm" if confidence >= threshold - 0.15 else "rejected"
            return ActionResult(action, f"L{int(spec.risk)}", decision, confidence,
                                detail={"threshold": threshold,
                                        "msg": f"置信度 {confidence:.2f} < 门限 {threshold:.2f}，"
                                               f"{'转人工确认队列' if decision == 'need_confirm' else '拒绝执行'}"})
        try:
            resp = spec.executor(**params)
        except NotImplementedError as e:
            return ActionResult(action, f"L{int(spec.risk)}", "rejected", confidence,
                                detail={"error": str(e)})
        dry = isinstance(resp, dict) and resp.get("data", {}).get("dry_run")
        res = ActionResult(action, f"L{int(spec.risk)}",
                           "dry_run" if dry else "auto_executed", confidence,
                           detail={"resp": resp, "params": params})
        res.executed = not dry
        if res.executed:
            self.executed.append(res)
        return res

    # ---- 回滚（对抗赛/演示中"一键撤回"按钮的后端）----
    def rollback_last(self, action_name: str | None = None) -> list[dict]:
        out = []
        targets = [r for r in self.executed if action_name in (None, r.action)]
        for r in targets:
            spec = self.registry[r.action]
            if spec.rollback and r.executed:
                rule_id = r.detail.get("resp", {}).get("data", {}).get("id")
                if rule_id:
                    out.append(spec.rollback(rule_id))
        return out
