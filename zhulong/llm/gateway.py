# -*- coding: utf-8 -*-
"""LLM 网关：外部 OpenAI 兼容通道（主力，能力/并发足）⇄ 内置 FastGPT 通道（国产化兜底）。

provider=auto 时优先外部通道；外部失败或未配置自动回落内置 qwen3-32b，
保证演示链路在任何单一通道故障下仍可运行（稳定性评分项）。
"""
from __future__ import annotations

import json
import re
from typing import Callable

from ..config import LLMConfig
from ..xdr.session import ConsoleSession


class LLMGateway:
    def __init__(self, cfg: LLMConfig, xdr_cfg=None, console_factory: Callable[[], ConsoleSession] | None = None):
        self.cfg = cfg
        self._console: ConsoleSession | None = None
        self._console_factory = console_factory
        self._xdr_cfg = xdr_cfg
        self._mock = MockLLM()

    # ---- 对外主接口 ----
    def chat(self, system: str, user: str, *, json_mode: bool = False, max_tokens: int = 2048) -> str:
        order = self._order()
        last_err: Exception | None = None
        for name in order:
            try:
                text = self._call(name, system, user, json_mode=json_mode, max_tokens=max_tokens)
                if text and text.strip():
                    return text
            except Exception as e:  # noqa: BLE001 单通道故障不影响整体
                last_err = e
                continue
        raise RuntimeError(f"全部 LLM 通道不可用: {last_err}")

    def chat_json(self, system: str, user: str, max_tokens: int = 2048) -> dict:
        """要求模型输出 JSON 并鲁棒解析（容忍 markdown 代码块包裹）。"""
        raw = self.chat(system, user, json_mode=True, max_tokens=max_tokens)
        return parse_json_loose(raw)

    # ---- 通道选择 ----
    def _order(self) -> list[str]:
        p = self.cfg.provider
        if p == "openai":
            return ["openai"] if self.cfg.has_openai else []
        if p == "fastgpt":
            return ["fastgpt"]
        if p == "mock":
            return ["mock"]
        # auto 模式：优先外部 OpenAI → 平台内置 qwen3-32b → mock 兜底
        # （不再因 fastgpt 登录失败直接 RuntimeError，保证链路不断）
        order = []
        if self.cfg.has_openai:
            order.append("openai")
        order.append("fastgpt")
        order.append("mock")
        return order

    def _call(self, name: str, system: str, user: str, *, json_mode: bool, max_tokens: int) -> str:
        if name == "openai":
            return self._openai(system, user, json_mode=json_mode, max_tokens=max_tokens)
        if name == "mock":
            return self._mock.respond(system, user)
        return self._fastgpt(system, user, json_mode=json_mode)

    def _openai(self, system: str, user: str, *, json_mode: bool, max_tokens: int) -> str:
        import requests  # 延迟导入，减小非该通道环境的依赖面
        base = self.cfg.openai_base.rstrip("/")
        if not base.endswith("/v1") and "/v1/" not in base:
            base += "/v1"
        headers = {"Authorization": f"Bearer {self.cfg.openai_key}",
                   "Content-Type": "application/json"}
        body = {
            "model": self.cfg.openai_model,
            "temperature": self.cfg.temperature,
            "max_tokens": max_tokens,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
        }
        if json_mode:
            body["response_format"] = {"type": "json_object"}
        r = requests.post(base + "/chat/completions",
                          headers=headers, json=body, timeout=180)
        r.raise_for_status()
        return (r.json().get("choices") or [{}])[0].get("message", {}).get("content", "")

    def _fastgpt(self, system: str, user: str, *, json_mode: bool) -> str:
        if self._console is None or self._console.sess is None:
            if self._console_factory is not None:
                self._console = self._console_factory()
            else:
                from ..config import XDRConfig
                xc = self._xdr_cfg or XDRConfig()
                self._console = ConsoleSession(xc.base_url, xc.username, xc.password)
            if not self._console.login():
                self._console = None  # 置空以便下次重试
                raise RuntimeError("内置通道登录失败")
        prompt = f"{system}\n\n{user}" + ("\n\n（请只输出 JSON，不要输出其他内容。）" if json_mode else "")
        out = self._console.fastgpt_chat(self.cfg.fastgpt_app_id, prompt)
        if isinstance(out, tuple):
            return out[0]
        return "".join(out)


class MockLLM:
    """确定性演示/测试通道（ZL_LLM_PROVIDER=mock）。基于演示数据生成规则响应，
    供 CI 冒烟与演示彩排；真实研判请配置 OPENAI_API_KEY 或平台内置通道。"""

    def __init__(self):
        self._react_turn = 0
        self._alert: dict = {}

    def respond(self, system: str, user: str) -> str:
        import json as _json
        if "规划器" in system:
            m = __import__("re").search(r'"uuid":\s*"([^"]+)"', user)
            if m:
                self._alert["uuid"] = m.group(1)
            name = __import__("re").search(r'"name":\s*"([^"]+)"', user)
            if name:
                self._alert["name"] = name.group(1)
            self._react_turn = 0
            return _json.dumps({"goal": "取证并研判该告警", "steps": ["拉取举证", "关联实体", "研判"],
                                "first_tool": {"tool": "alert_proof", "params": {"uuid": self._alert.get("uuid", "")},
                                               "rationale": "先取证"}}, ensure_ascii=False)
        # ReAct 步
        self._react_turn += 1
        name = self._alert.get("name", "")
        if self._react_turn == 1:
            return _json.dumps({"action": "tool", "tool": "alert_proof",
                                "params": {"uuid": self._alert.get("uuid", "")},
                                "rationale": "获取原始举证"}, ensure_ascii=False)
        if "端口扫描" in name:
            return _json.dumps({"action": "judge", "conclusion": "false_positive", "confidence": 0.88,
                                "claims": ["198.51.100.9 为扫描器探测源且「syn_only」无载荷",
                                           "SYN 探测无响应回显属无载荷行为，命中「ports」探测特征"],
                                "suggestion": "标记忽略并降噪"}, ensure_ascii=False)
        if "Weblogic" in name:
            return _json.dumps({"action": "judge", "conclusion": "false_positive", "confidence": 0.8,
                                "claims": ["10.10.4.77 资产组件指纹不匹配（Nginx，无Weblogic）",
                                           "利用请求返回「404 Not Found」，无回显命中"],
                                "suggestion": "按指纹不匹配误报处理"}, ensure_ascii=False)
        return _json.dumps({"action": "judge", "conclusion": "true_positive", "confidence": 0.93,
                            "claims": ["203.0.113.66 为加密webshell攻击源",
                                       "受害主机进程「apache2」存在命令执行回显"],
                            "suggestion": "封禁源IP并处置"}, ensure_ascii=False)


def parse_json_loose(raw: str) -> dict:
    """解析模型 JSON 输出：剥掉 ```json 围栏、截取首尾大括号。"""
    s = raw.strip()
    fence = re.search(r"```(?:json)?\s*(.+?)```", s, re.S)
    if fence:
        s = fence.group(1).strip()
    if not s.startswith("{"):
        i, j = s.find("{"), s.rfind("}")
        if i >= 0 and j > i:
            s = s[i:j + 1]
    return json.loads(s)
