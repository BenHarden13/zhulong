# -*- coding: utf-8 -*-
"""XDR 开放接口客户端：联动码 AKSK 签名通道。

读操作直接放行；写操作受 PolicyConfig.allow_write 门禁（默认 dry-run），
全部写动作落审计日志。方法/路径来自《深信服XDR平台接口开放列表》(124 个)。
注意：该平台部分"新增"类接口文档标注为 GET，此处以文档为准。
"""
from __future__ import annotations

import json
import os
import time
from datetime import datetime
from typing import Any

import requests
import urllib3

from ..config import Config
from .aksk import Signature

urllib3.disable_warnings()

# ---- 精选端点（文档原method, uri）----
EP = {
    "alerts_list":        ("GET", "/api/xdr/v1/alerts/list"),
    "alert_proof":        ("POST", "/api/xdr/v1/alerts/:uuid/proof"),
    "alert_agg":          ("GET", "/api/xdr/v1/alerts/aggregation"),
    "alert_ipstats":      ("GET", "/api/xdr/v1/alerts/ipinfosstats"),
    "inc_entities":       ("POST", "/api/xdr/v1/incidents/:uuid/entities/{kind}"),  # kind: ip/dns/host/file/process/innerip
    "inc_proof":          ("POST", "/api/xdr/v1/incidents/:uuid/proof"),
    "vuls_list":          ("GET", "/api/xdr/v1/vuls/risk/list"),
    "vuls_baseline":      ("GET", "/api/xdr/v1/vuls/baseline/list"),
    "assets_total":       ("GET", "/api/xdr/v1/assets/total"),
    "bigscreen_score":    ("GET", "/api/xdr/v1/bigscreen/total/score"),
    "gpt_enabled":        ("POST", "/api/xdr/v1/incidents/gpt/isenabled"),
    # ---- 写操作（受 allow_write 门禁）----
    "block_ip_network":   ("GET", "/api/xdr/v1/responses/blockiprule/network"),   # 新增网侧封禁
    "block_ip_endpoint":  ("GET", "/api/xdr/v1/responses/blockiprule/endpoint"),  # 新增端侧封禁
    "unblock_ip":         ("GET", "/api/xdr/v1/responses/blockiprule/unblock"),
    "block_rule_list":    ("GET", "/api/xdr/v1/responses/blockiprule/list"),
    "isolate_list":       ("GET", "/api/xdr/v1/responses/host/isolate/list"),
    "unisolate_host":     ("GET", "/api/xdr/v1/responses/host/unisolate"),
    "whitelist_add":      ("GET", "/api/xdr/v1/whitelists"),
    "whitelist_del":      ("DELETE", "/api/xdr/v1/whitelists"),
    "alert_dealstatus":   ("GET", "/api/xdr/v1/alerts/dealstatus"),               # 批量处置告警
    "incident_dealstatus": ("GET", "/api/xdr/v1/incidents/dealstatus"),           # 批量处置事件
}

WRITE_ENDPOINTS = {
    "block_ip_network", "block_ip_endpoint", "unblock_ip", "isolate_host", "unisolate_host",
    "whitelist_add", "whitelist_del", "alert_dealstatus", "incident_dealstatus",
}
_WRITE_URIS = {EP[k][1] for k in WRITE_ENDPOINTS if k in EP}


class XDRError(RuntimeError):
    pass


class XDRClient:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        if not cfg.xdr.has_aksk:
            raise XDRError("缺少联动码/ak/sk：请在 XDR 控制台 配置管理→系统设置→开放性→联动码管理 新增后配置 XDR_AUTH_CODE")
        self.sig = Signature(auth_code=cfg.xdr.auth_code or None,
                             ak=cfg.xdr.ak or None, sk=cfg.xdr.sk or None)
        self.sess = requests.Session()
        self.sess.verify = cfg.xdr.verify_tls

    # ---- 底层 ----
    def request(self, name_or_uri: str, *, method: str | None = None,
                params: dict | None = None, body: dict | None = None,
                path_vars: dict | None = None, _retries: int = 2) -> dict:
        if name_or_uri.startswith("/"):
            uri, m = name_or_uri, (method or "GET")
        else:
            m, uri = EP[name_or_uri]
            m = method or m
        if path_vars:
            for k, v in path_vars.items():
                uri = uri.replace(f":{k}", str(v)).replace(f"{{{k}}}", str(v))

        write = name_or_uri in WRITE_ENDPOINTS or uri in _WRITE_URIS
        if write and not self.cfg.policy.allow_write:
            entry = {"ts": datetime.now().isoformat(), "action": "DRY_RUN", "name": name_or_uri,
                     "uri": uri, "params": params, "body": body}
            self._audit(entry)
            return {"code": 0, "message": "dry-run（未启用 ZL_ALLOW_WRITE，未真实下发）", "data": {"dry_run": True}}

        url = self.cfg.xdr.base_url.rstrip("/") + uri
        payload = json.dumps(body, ensure_ascii=False) if body is not None else ""
        for attempt in range(_retries + 1):
            try:
                headers = self.sig.sign_headers(m, url, params=params or {}, payload=payload)
                r = self.sess.request(m, url, headers=headers, params=params or {},
                                       data=payload if payload else None, timeout=30)
                if r.status_code == 401 and attempt < _retries:
                    time.sleep(1.5)
                    continue
                try:
                    j = r.json()
                except Exception:
                    raise XDRError(f"非JSON响应 {r.status_code}: {r.text[:120]}")
                if write:
                    self._audit({"ts": datetime.now().isoformat(), "action": "EXECUTE",
                                 "name": name_or_uri, "uri": uri, "params": params, "body": body,
                                 "resp_code": j.get("code"), "resp_msg": str(j.get("message"))[:200]})
                return j
            except (requests.ConnectionError, requests.Timeout) as e:
                if attempt >= _retries:
                    raise XDRError(f"请求失败 {uri}: {e}") from e
                time.sleep(2 * (attempt + 1))
        raise XDRError("unreachable")

    def _audit(self, entry: dict):
        path = self.cfg.policy.audit_log
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")

    # ---- 读操作 ----
    def list_alerts(self, page: int = 1, size: int = 20, filters: dict | None = None) -> dict:
        """官方 schema（openapi_specs.json）：POST /alerts/list 结构化过滤体。"""
        import time as _t
        now = int(_t.time())
        body = {
            "uuIds": [], "page": page, "pageSize": size,
            "startTimestamp": now - 7 * 86400, "endTimestamp": now,
            "timeField": "lastTime", "sortField": "lastTime", "sortOrder": "desc",
            "alertDealStatus": [], "productType": [], "severities": [],
            "accessDirections": [], "hostBranchId": [], "platformHostBranchIds": [],
            "threatDefines": [], "read": True, "hostAssetIds": [],
            "platformHostAssetIds": [], "srcIps": [], "dstIps": [],
        }
        body.update(filters or {})
        return self.request("alerts_list", method="POST", body=body)

    def alert_proof(self, alert_uuid: str) -> dict:
        return self.request("alert_proof", method="POST", path_vars={"uuid": alert_uuid}, body={})

    def incident_entities(self, incident_uuid: str, kind: str = "ip") -> dict:
        assert kind in ("ip", "dns", "host", "file", "process", "innerip")
        return self.request("inc_entities", path_vars={"uuid": incident_uuid, "kind": kind}, body={})

    def incident_proof(self, incident_uuid: str) -> dict:
        return self.request("inc_proof", path_vars={"uuid": incident_uuid}, body={})

    def list_vuls(self, page: int = 1, size: int = 20) -> dict:
        return self.request("vuls_list", params={"page": page, "size": size})

    def gpt_enabled(self) -> dict:
        return self.request("gpt_enabled", method="POST", body={})

    # ---- 写操作（分级授权动作的实际落地）----
    def block_ip(self, ip: str, *, scope: str = "network", duration: str = "24h",
                 reason: str = "") -> dict:
        name = "block_ip_network" if scope == "network" else "block_ip_endpoint"
        return self.request(name, params={"ip": ip, "duration": duration, "reason": reason})

    def unblock_ip(self, rule_id: str) -> dict:
        return self.request("unblock_ip", params={"id": rule_id})

    def isolate_host(self, host_ip: str) -> dict:
        # 文档中隔离主机新增接口未在精选列表，回退到列表查询确认；此处预留
        raise NotImplementedError("端侧隔离需 EDR 在线；演示环境使用 block_ip 与白名单动作")

    def add_whitelist(self, **kw) -> dict:
        return self.request("whitelist_add", params=kw)

    def set_alert_status(self, alert_uuids: list[str], status: int, opinion: str = "") -> dict:
        return self.request("alert_dealstatus",
                            params={"uuids": ",".join(alert_uuids), "dealStatus": status, "dealMsg": opinion})
