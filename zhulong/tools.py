# -*- coding: utf-8 -*-
"""统一工具注册表：一套工具定义，三个消费端。

  ① core/controller.py  —— SuperAgent ReAct 循环（挑战任务）
  ② mcp_server.py        —— OpenClaw 外接 MCP（stdio）+ FastGPT 外部 HTTP 工具（swagger）
  ③ scripts/demo_triage.py —— 端到端演示链

安全设计（吸收 Wazuh-MCP-Server 范式）：
- 读工具默认开放；写工具默认关闭（ZL_ALLOW_WRITE=1 才可用），fail-closed
- 所有工具输出过 sanitize()：截断 + 凭据打码，防止工具输出污染上下文（抗注入基础）
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Callable

_CRED_MASK = re.compile(r"(?i)(api[_-]?key|token|secret|password|passwd|authorization)['\"]?\s*[:=]\s*['\"]?[^\s'\",;}]{4,}")


def sanitize(text: str, limit: int = 4000) -> str:
    """工具输出统一清洗：凭据打码 + 截断。抗间接提示注入的第一道墙。"""
    if not isinstance(text, str):
        text = json.dumps(text, ensure_ascii=False)
    text = _CRED_MASK.sub(r"\1=***MASKED***", text)
    if len(text) > limit:
        text = text[:limit] + f"\n…（截断，原长 {len(text)}）"
    return text


@dataclass
class Tool:
    name: str
    desc: str
    params: dict[str, str]           # 参数名 → 说明
    fn: Callable[..., Any]
    write: bool = False              # 写操作需 ZL_ALLOW_WRITE
    risk: str = "L0"

    def schema(self) -> dict:
        return {"name": self.name, "description": self.desc,
                "parameters": {k: {"type": "string", "description": v} for k, v in self.params.items()}}


class ToolRegistry:
    def __init__(self):
        self._tools: dict[str, Tool] = {}

    def register(self, tool: Tool):
        self._tools[tool.name] = tool
        return tool

    def get(self, name: str) -> Tool | None:
        return self._tools.get(name)

    def all(self) -> list[Tool]:
        return list(self._tools.values())

    def enabled_for_agent(self, allow_write: bool) -> list[Tool]:
        return [t for t in self._tools.values() if allow_write or not t.write]


def build_registry(client, knowledge_cards=None, allow_write: bool = False) -> ToolRegistry:
    """client: XDRClient；knowledge_cards: knowledge.cards.CardStore（可None）"""
    reg = ToolRegistry()

    def _j(v: Any) -> str:
        return sanitize(json.dumps(v, ensure_ascii=False))

    reg.register(Tool("list_alerts", "查询XDR安全告警列表（可按等级/时间过滤）",
                      {"page": "页码", "size": "每页条数", "riskLevel": "等级：critical/high/middle/low"},
                      lambda page="1", size="10", riskLevel="": _j(client.list_alerts(
                          int(page), int(size), {"riskLevel": riskLevel} if riskLevel else None))))

    from .xdr import fields as XDR_FIELDS

    reg.register(Tool("alert_proof", "获取单条告警的举证详情（HTTP请求响应体/ATT&CK/GPT研判/检测引擎等全量证据）",
                      {"uuid": "告警UUID"},
                      lambda uuid: XDR_FIELDS.extract_evidence(client.alert_proof(uuid))))

    reg.register(Tool("incident_entities", "获取安全事件的处置实体（ip/dns/host/file/process/innerip）",
                      {"uuid": "事件UUID", "kind": "实体类型 ip|dns|host|file|process|innerip"},
                      lambda uuid, kind="ip": _j(client.incident_entities(uuid, kind))))

    reg.register(Tool("incident_proof", "获取安全事件的举证信息（攻击故事线）",
                      {"uuid": "事件UUID"},
                      lambda uuid: _j(client.incident_proof(uuid))))

    reg.register(Tool("list_vulns", "查询脆弱性（漏洞/弱密码）列表",
                      {"page": "页码", "size": "条数"},
                      lambda page="1", size="10": _j(client.list_vuls(int(page), int(size)))))

    reg.register(Tool("platform_score", "获取大屏安全评分（态势总览）", {},
                      lambda: _j(client.request("bigscreen_score"))))

    reg.register(Tool("gpt_enabled", "查询安全GPT授权状态", {},
                      lambda: _j(client.gpt_enabled())))

    if knowledge_cards is not None:
        from .knowledge.hybrid import build_default_index
        _index = build_default_index(include_attck=True, cards=knowledge_cards)

        def _kb_query(query: str) -> str:
            hits = _index.search(query, topk=3)
            cards_hit = knowledge_cards.recall(query, topk=1)
            out = {"hybrid_hits": hits}
            if cards_hit:
                out["card_hit"] = cards_hit[0].get("title"), cards_hit[0].get("body", "")[:200]
            return _j(out)

        reg.register(Tool("kb_query", "检索安全知识（知识卡+ATT&CK图谱混合检索，支持中文/TID/CVE）",
                          {"query": "自然语言查询，可含告警名称/特征/TID/CVE"},
                          _kb_query))

    # ---- 写操作（默认 fail-closed）----
    def _blocked(*_a, **_k):
        return json.dumps({"error": "写操作未启用：设 ZL_ALLOW_WRITE=1 并配置联动码后开放"},
                          ensure_ascii=False)
    reg.register(Tool("block_ip", "封禁攻击IP（网侧，可逆，支持解封）", {"ip": "IP", "reason": "原因"},
                      (lambda ip, reason="烛龙自动处置": _j(client.block_ip(ip, reason=reason)))
                      if allow_write else _blocked, write=True, risk="L2"))
    reg.register(Tool("add_whitelist", "新增白名单（误报收敛）", {"ip": "IP/域名", "reason": "原因"},
                      (lambda ip, reason="烛龙误报降噪": _j(client.add_whitelist(value=ip, reason=reason)))
                      if allow_write else _blocked, write=True, risk="L1"))
    reg.register(Tool("mark_alert", "告警打标处置（状态流转）", {"uuid": "告警UUID", "status": "状态码", "msg": "意见"},
                      (lambda uuid, status="20", msg="烛龙研判处置": _j(client.set_alert_status([uuid], int(status), msg)))
                      if allow_write else _blocked, write=True, risk="L0"))
    return reg
