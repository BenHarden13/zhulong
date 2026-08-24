# -*- coding: utf-8 -*-
"""XDR 告警字段统一注册表——全项目唯一的字段定义来源。

**设计原则**：
- 所有涉及 XDR 告警字段的代码（查询请求 / 行映射 / 证据提取 / 客户端透传）
  都从这里取字段定义，禁止在调用方硬编码字段名列表。
- 字段分类、标签、截断限制、是否为证据字段等信息集中在 FieldDef 里。
- 新增字段只需在此文件加一行，全链路自动生效。

**字段来源**：浏览器抓包模板 logs/alert_query_body.json（120+ 字段），
对齐 XDR 平台 AlertView 全量 schema。
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any


# ---- 分类常量 ----
CAT_BASIC = "basic"           # 基础标识
CAT_NETWORK = "network"        # 网络元数据
CAT_HTTP = "http_evidence"     # ★ 核心 HTTP 证据
CAT_ATTCK = "attck"           # ATT&CK 战术技术
CAT_GPT = "gpt_judgment"      # ★ 平台安全 GPT 研判
CAT_ATTACK = "attack_result"  # 攻击结果与置信
CAT_ENGINE = "engine"         # 检测引擎
CAT_DISPOSAL = "disposal"     # 处置与关联
CAT_ASSET = "asset"           # 资产信息
CAT_TRACE = "trace"           # 溯源
CAT_TIMELINE = "timeline"     # 时间线


@dataclass
class FieldDef:
    """单个字段的定义。"""
    name: str                         # XDR API 字段名
    category: str                     # 分类（CAT_* 之一）
    label: str = ""                   # 中文标签（证据摘要用）
    is_evidence: bool = False         # 是否为证据字段（影响证据摘要构建）
    max_len: int = 0                  # 截断长度（0=不截断）
    flat: bool = False                # 是否需要展平（list[{originalValue}] → 标量）
    agent_key: str = ""               # 映射到 agent alert 的 key（空=与 name 同）
    spl_filter: str = ""              # SPL 过滤表达式（如有）

    @property
    def key(self) -> str:
        """agent alert 中使用的 key。"""
        return self.agent_key or self.name


# ============================================================================
# 全量字段注册表——从浏览器抓包模板 logs/alert_query_body.json 对齐
# 新增/删除字段只改这里，全链路自动生效。
# ============================================================================
_REGISTRY: list[FieldDef] = [
    # ---- 基础标识 ----
    FieldDef("lastTime", CAT_BASIC, "最近发现时间"),
    FieldDef("firstTime", CAT_BASIC, "首次发现时间"),
    FieldDef("name", CAT_BASIC, "告警名称"),
    FieldDef("severity", CAT_BASIC, "告警等级"),
    FieldDef("uuId", CAT_BASIC, "告警ID", agent_key="uuid"),
    FieldDef("description", CAT_BASIC, "告警描述"),
    FieldDef("threatClass", CAT_BASIC, "威胁大类"),
    FieldDef("threatType", CAT_BASIC, "威胁类型"),
    FieldDef("threatSubType", CAT_BASIC, "威胁子类"),
    FieldDef("threatDefine", CAT_BASIC, "威胁定义"),

    # ---- 网络元数据 ----
    FieldDef("srcIp", CAT_NETWORK, "源IP", flat=True),
    FieldDef("dstIp", CAT_NETWORK, "目的IP", flat=True),
    FieldDef("hostIp", CAT_NETWORK, "主机IP"),
    FieldDef("srcPort", CAT_NETWORK, "源端口", flat=True),
    FieldDef("dstPort", CAT_NETWORK, "目的端口", flat=True),
    FieldDef("respStatus", CAT_NETWORK, "响应状态码"),
    FieldDef("accessDirection", CAT_NETWORK, "访问方向"),
    FieldDef("url", CAT_NETWORK, "攻击URL", flat=True),
    FieldDef("userAgent", CAT_NETWORK, "User-Agent"),
    FieldDef("reqCookie", CAT_NETWORK, "请求Cookie"),

    # ---- ★ 核心 HTTP 证据（三重校验门的证据来源） ----
    FieldDef("requestHead", CAT_HTTP, "请求头", is_evidence=True, max_len=2000, flat=True),
    FieldDef("requestBody", CAT_HTTP, "请求体", is_evidence=True, max_len=2000, flat=True),
    FieldDef("responseHead", CAT_HTTP, "响应头", is_evidence=True, max_len=2000, flat=True),
    FieldDef("responseBody", CAT_HTTP, "响应体", is_evidence=True, max_len=2000, flat=True),

    # ---- ATT&CK 战术技术 ----
    FieldDef("attckTechnique", CAT_ATTCK, "ATT&CK技术", is_evidence=True, flat=True),
    FieldDef("attckSubTechnique", CAT_ATTCK, "ATT&CK子技术", flat=True),

    # ---- ★ 平台安全 GPT 研判结论（强信号） ----
    FieldDef("gptResult", CAT_GPT, "GPT研判结论", is_evidence=True),
    FieldDef("gptSubResult", CAT_GPT, "GPT研判子结论", is_evidence=True),
    FieldDef("gptAction", CAT_GPT, "GPT建议动作"),
    FieldDef("gptRespAction", CAT_GPT, "GPT响应动作"),

    # ---- 攻击结果与置信 ----
    FieldDef("attackResult", CAT_ATTACK, "攻击结果", is_evidence=True),
    FieldDef("confidence", CAT_ATTACK, "置信度"),
    FieldDef("stage", CAT_ATTACK, "攻击阶段"),
    FieldDef("riskTag", CAT_ATTACK, "风险标签", flat=True),

    # ---- 检测引擎 ----
    FieldDef("engineName", CAT_ENGINE, "检测引擎", flat=True),
    FieldDef("ruleIds", CAT_ENGINE, "规则ID", flat=True),
    FieldDef("alertRuleId", CAT_ENGINE, "告警规则ID"),
    FieldDef("similarRuleId", CAT_ENGINE, "相似规则ID"),

    # ---- 处置与关联 ----
    FieldDef("dealStatus", CAT_DISPOSAL, "处置状态"),
    FieldDef("dealAction", CAT_DISPOSAL, "处置动作"),
    FieldDef("disposalRecord", CAT_DISPOSAL, "处置记录"),
    FieldDef("whiteStatus", CAT_DISPOSAL, "加白状态"),
    FieldDef("suspectedMisReport", CAT_DISPOSAL, "疑似误报"),
    FieldDef("incidentRootIds", CAT_DISPOSAL, "关联事件ID", flat=True),
    FieldDef("incidentRelated", CAT_DISPOSAL, "是否关联事件"),

    # ---- 资产信息 ----
    FieldDef("hostClassifyId", CAT_ASSET, "主机分类"),
    FieldDef("hostClassify1Id", CAT_ASSET, "主机一级分类"),
    FieldDef("hostCountryName", CAT_ASSET, "主机所在国家"),
    FieldDef("hostProvinceName", CAT_ASSET, "主机所在省份"),
    FieldDef("hostAddress", CAT_ASSET, "主机地址"),
    FieldDef("hostAssetId", CAT_ASSET, "主机资产ID"),
    FieldDef("hostGroupIds", CAT_ASSET, "主机组", flat=True),
    FieldDef("srcIpInfos", CAT_ASSET, "源IP信息", flat=True),
    FieldDef("dstIpInfos", CAT_ASSET, "目的IP信息", flat=True),
    FieldDef("devSourceNames", CAT_ASSET, "数据源", flat=True),
    FieldDef("devices", CAT_ASSET, "设备", flat=True),

    # ---- 溯源 ----
    FieldDef("xUserName", CAT_TRACE, "X用户名"),
    FieldDef("xUserGroup", CAT_TRACE, "X用户组"),
    FieldDef("newestUsername", CAT_TRACE, "最新用户名"),
    FieldDef("responsible", CAT_TRACE, "责任人"),
    FieldDef("recommendation", CAT_TRACE, "处置建议", is_evidence=True, max_len=500),
    FieldDef("proofType", CAT_TRACE, "证据类型", flat=True),
    FieldDef("logTraceInfo", CAT_TRACE, "日志溯源信息"),

    # ---- 时间线 ----
    FieldDef("occurTime", CAT_TIMELINE, "发生时间"),
    FieldDef("insertTime", CAT_TIMELINE, "入库时间"),
    FieldDef("uploadTime", CAT_TIMELINE, "上传时间"),
    FieldDef("disposeTime", CAT_TIMELINE, "处置时间"),
    FieldDef("gptStartAt", CAT_TIMELINE, "GPT开始时间"),
    FieldDef("gptEndAt", CAT_TIMELINE, "GPT结束时间"),
    FieldDef("gptAnalyzeTime", CAT_TIMELINE, "GPT分析时间"),
]

# ---- 索引 ----
_BY_NAME: dict[str, FieldDef] = {f.name: f for f in _REGISTRY}
_BY_CATEGORY: dict[str, list[FieldDef]] = {}
for _f in _REGISTRY:
    _BY_CATEGORY.setdefault(_f.category, []).append(_f)


# ============================================================================
# 公共 API
# ============================================================================

def all_query_fields() -> list[str]:
    """返回所有应从 XDR API 请求的字段名列表（用于 tableFields）。"""
    return [f.name for f in _REGISTRY]


def all_agent_fields() -> list[str]:
    """返回所有映射到 agent alert 的字段 key 列表。"""
    return [f.key for f in _REGISTRY]


def evidence_fields() -> list[FieldDef]:
    """返回所有证据字段（is_evidence=True）。"""
    return [f for f in _REGISTRY if f.is_evidence]


def fields_by_category(category: str) -> list[FieldDef]:
    """返回指定分类的所有字段。"""
    return _BY_CATEGORY.get(category, [])


def get(name: str) -> FieldDef | None:
    """按字段名查找定义。"""
    return _BY_NAME.get(name)


# ---- 单元格展平 ----

def norm_cell(v: Any, field_def: FieldDef | None = None) -> Any:
    """UI 单元格结构 {originalValue,renderValue,data[]} → 原始值。

    如果 field_def.flat=True，list 类型展平为标量（取首元素）。
    """
    if v is None:
        return None
    if isinstance(v, dict):
        if "originalValue" in v:
            return v["originalValue"]
        if "data" in v and isinstance(v["data"], list):
            vals = []
            for d in v["data"]:
                if isinstance(d, dict) and "originalValue" in d:
                    vals.append(d["originalValue"])
                elif isinstance(d, dict) and "value" in d:
                    vals.append(d["value"])
                else:
                    vals.append(d)
            if field_def and field_def.flat:
                return vals[0] if len(vals) == 1 else vals
            return vals
    if isinstance(v, list) and field_def and field_def.flat:
        # list[{originalValue}] → list[scalar]
        vals = []
        for item in v:
            if isinstance(item, dict) and "originalValue" in item:
                vals.append(item["originalValue"])
            elif isinstance(item, dict) and "value" in item:
                vals.append(item["value"])
            else:
                vals.append(item)
        return vals[0] if len(vals) == 1 else vals
    return v


def _trunc(v: Any, max_len: int) -> Any:
    """截断字符串值到指定长度。"""
    if max_len <= 0 or not isinstance(v, str):
        return v
    if len(v) > max_len:
        return v[:max_len] + "...[截断]"
    return v


def to_agent_alert(raw: dict) -> dict:
    """将 XDR 内部查询的原始行转换为 SuperAgent 告警格式。

    全量字段透传，证据字段截断后保留。所有字段映射从此函数统一管理，
    不再在各调用方硬编码。
    """
    sev_map = {"5": "critical", "4": "high", "3": "middle", "2": "low", "1": "low",
               "严重": "critical", "高危": "high", "中危": "middle", "低危": "low"}
    sev = str(raw.get("severity", ""))

    out: dict[str, Any] = {}
    for fd in _REGISTRY:
        val = raw.get(fd.name)
        val = norm_cell(val, fd)
        if fd.max_len > 0:
            val = _trunc(val, fd.max_len)
        out[fd.key] = val

    # 重写 riskLevel（severity → agent 风格）
    out["riskLevel"] = sev_map.get(sev, "middle")
    out["dataSource"] = "XDR平台(真实)"

    # 构建证据摘要（供 Blackboard.add_raw 抽取 IOC + 供质疑门审视）
    evidence_parts = []
    for fd in _REGISTRY:
        if not fd.is_evidence:
            continue
        val = out.get(fd.key)
        if val is None or str(val).strip() == "" or str(val) == "[]":
            continue
        text = val if isinstance(val, str) else json.dumps(val, ensure_ascii=False)
        if fd.max_len > 0 and len(text) > fd.max_len:
            text = text[:fd.max_len] + "...[截断]"
        evidence_parts.append(f"[{fd.label}] {text}")

    out["evidence"] = "\n".join(evidence_parts) if evidence_parts else ""
    return out


def extract_evidence(raw: dict, *, limit: int = 6000) -> str:
    """从 alert_proof 响应中提取结构化证据摘要。

    分类返回各字段，每类有内容才输出。这样 Blackboard.add_raw 能高效抽取 IOC，
    质疑门能看到关键证据而非原始 JSON 噪声。
    """
    data = (raw.get("data") or raw) if isinstance(raw, dict) else {}
    if not isinstance(data, dict):
        return json.dumps(raw, ensure_ascii=False)[:limit]

    sections: list[str] = []

    # 按分类输出，每类聚合为一个 section
    cat_labels = {
        CAT_BASIC: "基础信息",
        CAT_NETWORK: "网络特征",
        CAT_HTTP: "HTTP证据",
        CAT_ATTCK: "ATT&CK",
        CAT_GPT: "平台GPT研判",
        CAT_ATTACK: "攻击结果",
        CAT_ENGINE: "检测引擎",
        CAT_DISPOSAL: "处置与关联",
        CAT_ASSET: "资产信息",
        CAT_TRACE: "溯源",
        CAT_TIMELINE: "时间线",
    }

    for cat, label in cat_labels.items():
        items = {}
        for fd in fields_by_category(cat):
            val = data.get(fd.key) if fd.key in data else data.get(fd.name)
            if val is None or str(val).strip() == "" or str(val) == "[]":
                continue
            if fd.max_len > 0 and isinstance(val, str):
                val = _trunc(val, fd.max_len)
            items[fd.key] = val
        if items:
            if cat == CAT_HTTP:
                # HTTP 证据单独分行输出，避免 JSON 嵌套
                for fd in fields_by_category(cat):
                    val = items.get(fd.key)
                    if val is not None and str(val).strip() and str(val) != "[]":
                        text = val if isinstance(val, str) else json.dumps(val, ensure_ascii=False)
                        sections.append(f"[{fd.label}] {text}")
            else:
                sections.append(f"【{label}】" + json.dumps(items, ensure_ascii=False))

    # 预构建证据摘要（如果有）
    ev = data.get("evidence")
    if ev and isinstance(ev, str) and ev.strip():
        sections.append("【证据摘要】" + ev[:2000])

    result = "\n".join(sections) if sections else json.dumps(raw, ensure_ascii=False)[:3000]

    # sanitize: 凭据打码 + 截断
    from ..tools import sanitize
    return sanitize(result, limit)


def pass_through(alert: dict) -> dict:
    """将 agent alert 的全量字段透传为 alert_proof 返回格式。

    用于 RealAlertClient 等不需要二次查询的客户端——告警列表本身已包含全量证据，
    alert_proof 只需返回告警本体。
    """
    data = {"code": 0, "data": {}}
    for fd in _REGISTRY:
        val = alert.get(fd.key)
        if val is not None:
            data["data"][fd.key] = val
    data["data"]["source"] = "XDR平台(真实)内部SPL查询"
    return data
