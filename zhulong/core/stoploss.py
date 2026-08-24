# -*- coding: utf-8 -*-
"""止损与重规划治理：控制单条告警研判的开销与方向收敛。

维度（吸收 hxbai stoploss 的"假设空间重复度"思想）：
1. 步数预算：单告警 ReAct 步数上限（config.max_react_steps）
2. 停滞检测：连续 N 步黑板无新增事实 → 判定证据已穷尽
3. 方向收敛：连续工具调用序列高度相似（工具名 n-gram 重合）→ 强制换策略类
触发止损后输出三段式接力块（relay.py），供下一轮/人工接续。
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class StopLossState:
    steps: int = 0
    stale_steps: int = 0                 # 连续无新事实步数
    tool_history: list[str] = field(default_factory=list)
    strategy_switched: int = 0


class StopLoss:
    def __init__(self, max_steps: int = 24, max_stale: int = 4, repeat_tolerance: float = 0.6):
        self.max_steps = max_steps
        self.max_stale = max_stale
        self.repeat_tolerance = repeat_tolerance
        self.state = StopLossState()

    def observe(self, tool: str, new_facts: int) -> tuple[bool, str]:
        """每步调用：返回 (是否触发止损, 原因)。"""
        st = self.state
        st.steps += 1
        st.stale_steps = 0 if new_facts > 0 else st.stale_steps + 1
        st.tool_history.append(tool)

        # 单工具重复调用检测——第一次重复就警告（比之前更激进）
        if len(st.tool_history) >= 2:
            last_two = st.tool_history[-2:]
            if last_two[0] == last_two[1] and st.stale_steps >= 1:
                # 连续 2 次同一工具且无新事实 → 强制提示换工具
                if not st.tool_history[-1].startswith("FORCED_SWITCH_"):
                    st.tool_history.append(f"FORCED_SWITCH_{tool}")
                    return False, (f"换策略：{tool} 连续调用无新证据，请改用其他工具"
                                   f"（incident_entities/incident_proof/kb_query/list_vulns）"
                                   f"或直接提交研判")

        # 新增：即使不同工具，连续 2 步无新事实也提示证据可能已穷尽
        if st.stale_steps >= 2 and not st.tool_history[-1].startswith("FORCED_SWITCH_"):
            return False, ("证据可能已穷尽（连续2步无新事实），若已有HTTP证据和GPT研判结论，"
                           "建议直接提交研判而非继续调工具")

        if st.stale_steps >= self.max_stale:
            return True, f"连续 {st.stale_steps} 步无新增事实，证据已穷尽"
        if st.steps >= self.max_steps:
            return True, f"步数预算耗尽（{st.steps} 步）"
        if len(st.tool_history) >= 3 and self._recent_similarity() > self.repeat_tolerance:
            st.tool_history.clear()
            st.strategy_switched += 1
            if st.strategy_switched >= 3:
                return True, "假设空间重复度过高，多轮未收敛，强制止损"
            return False, "检测到工具序列重复，提示换策略类"
        return False, ""

    def _recent_similarity(self) -> float:
        h = self.state.tool_history
        if len(h) < 3:
            return 0.0
        recent = set(zip(h[-3:], h[-3:][1:]))
        prev = set(zip(h[-6:-2], h[-5:-1])) if len(h) >= 6 else set()
        if not prev:
            return 0.0
        return len(recent & prev) / max(1, len(recent))
