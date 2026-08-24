# -*- coding: utf-8 -*-
"""XDR 内部 SPL 查询通道（会话认证）：UI 同源接口，OpenClaw soc 技能同款路线。

当开放接口（联动码）某查询不可用时，本通道为等效后备——告警/事件列表走
/ngsoc/INCIDENT/api/v1/table/query/<handler>，SPL 过滤语法与界面"专家模式"一致。

字段定义统一由 xdr/fields.py 管理，本模块不硬编码任何字段名。
"""
from __future__ import annotations

import json
import os
import time
from typing import Any

from . import fields as F
from .session import ConsoleSession

_QUERY_URL = ("/ngsoc/INCIDENT/api/v1/table/query/{handler}"
              "?viewRegionId=ffffffffffffffffffffffff&onlySelfPlatform=false")

# spl.extensionParams 必须是 UI 抓包原串（简单值会触发"参数解析异常"），从抓包模板读取
_EXT_TPL = None
_ext_path = os.path.join(os.path.dirname(__file__), "..", "..", "logs", "alert_query_body.json")
if os.path.exists(_ext_path):
    try:
        with open(_ext_path, encoding="utf-8") as _f:
            _EXT_TPL = json.load(_f).get("spl", {}).get("extensionParams")
    except Exception:
        _EXT_TPL = None


def _base_body(handler: str, view: str, spl_orig: str, spl_mapped: str,
               begin: int, end: int, page: int, size: int) -> dict:
    """构造查询请求体。tableFields 从字段注册表统一取。"""
    query_fields = F.all_query_fields()
    return {
        "extensionParams": None,
        "spl": {"mappedSpl": spl_mapped, "originalSpl": spl_orig,
                "extensionParams": _EXT_TPL if _EXT_TPL is not None else "{}"},
        "serviceInfo": {"appName": "incident", "servletContextPath": "/",
                        "serviceType": "table", "handler": handler},
        "globalCondition": {"branchIds": [],
                            "time": {"timeField": "lastTime",
                                     "begin": {"type": "absolute", "value": begin},
                                     "end": {"type": "absolute", "value": end}}},
        "table": {"enable": True, "viewName": view, "aggregationStrategies": None,
                  "tableFields": [{"field": f, "show": True, "selected": True,
                                   "sort": "disable", "columnWidth": 120,
                                   "fixed": None, "dataType": "value"} for f in query_fields],
                  "pageNum": page, "pageSize": size, "selectAllPage": True},
    }


def _norm_cell(v: Any, field_name: str | None = None) -> Any:
    """UI 单元格结构 → 原始值。委托给 fields.norm_cell。"""
    fd = F.get(field_name) if field_name else None
    return F.norm_cell(v, fd)


class InternalQuery:
    def __init__(self, sess: ConsoleSession):
        self.s = sess

    def _query(self, handler: str, view: str, spl: str, spl_mapped: str,
               hours: int = 72, page: int = 1, size: int = 20) -> dict:
        now = int(time.time())
        body = _base_body(handler, view, spl, spl_mapped, now - hours * 3600, now, page, size)
        url = self.s.base + _QUERY_URL.format(handler=handler)
        r = self.s.sess.post(url, headers=self.s._h(), json=body, verify=False, timeout=60)
        j = r.json()
        rows = ((j.get("data") or {}).get("data")) or []
        # 逐字段规范化，field_name 传给 norm_cell 做展平判断
        out = []
        for it in rows:
            row = {}
            for k, v in it.items():
                fd = F.get(k)
                row[k] = F.norm_cell(v, fd)
            out.append(row)
        return {"total": (j.get("data") or {}).get("total"), "list": out}

    # SPL 过滤对齐浏览器抓包模板：排除已加白、已标误报、攻击失败、处置完成的告警，
    # 保留需要研判的有效告警（EDR/CWPP/青藤 中高危，或 GPT 研判非误报/非未成功）。
    _ALERT_SPL_EN = (
        'filter (whiteStatus = "未加白") AND (incidentRelated = false) '
        'AND (attackResult != "失败") '
        'AND (dealAction != "处置完成(标为误报)") '
        'AND ((devSourceNames in {"EDR","CWPP","青藤"} AND severity in {"5","4","3"}) '
        'OR (NOT (gptResult in {"误报","数据不足","真实攻击未成功","病毒木马活动"})))'
    )
    _ALERT_SPL_ZH = (
        'filter ( 加白状态 = "未加白" ) AND ( 是否关联事件 = false ) '
        'AND ( 攻击结果 != "失败" ) '
        'AND ( 处置动作 != "处置完成(标为误报)" ) '
        'AND ( ( 数据源 in {"EDR","CWPP","青藤"} AND 告警等级 in {"严重","高危","中危"} ) '
        'OR ( not (GPT研判结论 in { "误报", "数据不足", "真实攻击未成功", "病毒木马活动" } )) )'
    )

    def alerts(self, hours: int = 72, page: int = 1, size: int = 20) -> dict:
        return self._query("alertTableQueryHandler", "AlertView",
                           self._ALERT_SPL_EN, self._ALERT_SPL_ZH, hours, page, size)

    def incidents(self, hours: int = 72, page: int = 1, size: int = 20) -> dict:
        return self._query("incidentTableQueryHandler", "IncidentView",
                           'filter (dealStatus = "0")',
                           'filter ( 处置状态 = "待处置" )', hours, page, size)

    @staticmethod
    def to_agent_alert(raw: dict) -> dict:
        """内部行 → SuperAgent 告警格式。委托给 fields.to_agent_alert 统一管理。"""
        return F.to_agent_alert(raw)
