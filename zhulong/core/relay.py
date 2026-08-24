# -*- coding: utf-8 -*-
"""三段式接力块：跨轮次/跨会话的调查上下文无损传递。

格式（吸收 hxbai 的 handoff 设计）：
  【已确认事实】最小可复现证据（告警ID/实体/接口）
  【已排除路径】已证死路 + 一句原因（负知识）
  【下一步】具体到可直接执行的一个动作
用途：① SuperAgent 中断后恢复 ② CoT 时间线节点 ③ 转人工时的交接单。
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Relay:
    achieved: list[str] = field(default_factory=list)   # 已确认事实
    dead_ends: list[str] = field(default_factory=list)  # 已排除路径（负知识）
    next_step: str = ""

    def render(self) -> str:
        a = "\n".join(f"  ✓ {x}" for x in self.achieved) or "  （无）"
        d = "\n".join(f"  ✗ {x}" for x in self.dead_ends) or "  （无）"
        return f"【已确认事实】\n{a}\n【已排除路径】\n{d}\n【下一步】\n  → {self.next_step or '（待规划）'}"

    @classmethod
    def from_dict(cls, d: dict) -> "Relay":
        return cls(achieved=d.get("achieved", []), dead_ends=d.get("dead_ends", []),
                   next_step=d.get("next_step", ""))
