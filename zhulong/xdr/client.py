# -*- coding: utf-8 -*-
"""XDR 开放接口客户端：联动码 AKSK 签名通道。

读操作直接放行；写操作受 PolicyConfig.allow_write 门禁（默认 dry-run），
全部写动作落审计日志。方法/路径来自《深信服XDR平台接口开放列表》(124 个)。

关键修复（2025-01）：
  1. 所有端点统一 POST + JSON body（spec 中 paramType:2 即 body 参数，reqType 标注的 GET 不可信）
  2. Content-Type: application/json 必须在 sign_headers 之前注入 extra_headers
  3. session.trust_env = False 绕过系统代理，签名请求不可走代理
  4. json.dumps 用 ensure_ascii=True，中文字符会破坏 SHA256 签名导致 401
  5. block_ip 使用正确的 blockIpRule{type,mode,view} + devices[{devId,devType}] 结构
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

# ---- 精选端点（统一 POST + body）----
EP = {
    "alerts_list":        ("POST", "/api/xdr/v1/alerts/list"),
    "alert_proof":        ("POST", "/api/xdr/v1/alerts/:uuid/proof"),
    "alert_agg":          ("POST", "/api/xdr/v1/alerts/aggregation"),
    "alert_ipstats":      ("POST", "/api/xdr/v1/alerts/ipinfosstats"),
    "inc_entities":       ("POST", "/api/xdr/v1/incidents/:uuid/entities/{kind}"),  # kind: ip/dns/host/file/process/innerip
    "inc_proof":          ("POST", "/api/xdr/v1/incidents/:uuid/proof"),
    "vuls_list":          ("POST", "/api/xdr/v1/vuls/risk/list"),
    "vuls_baseline":      ("POST", "/api/xdr/v1/vuls/baseline/list"),
    "assets_total":       ("POST", "/api/xdr/v1/assets/total"),
    "bigscreen_score":    ("POST", "/api/xdr/v1/bigscreen/total/score"),
    "gpt_enabled":        ("POST", "/api/xdr/v1/incidents/gpt/isenabled"),
    # ---- 写操作（受 allow_write 门禁）----
    "block_ip_network":   ("POST", "/api/xdr/v1/responses/blockiprule/network"),   # 新增网侧封禁
    "block_ip_endpoint":  ("POST", "/api/xdr/v1/responses/blockiprule/endpoint"),  # 新增端侧封禁
    "unblock_ip":         ("POST", "/api/xdr/v1/responses/blockiprule/unblock"),
    "block_rule_list":    ("POST", "/api/xdr/v1/responses/blockiprule/list"),
    "block_rule_detail":  ("POST", "/api/xdr/v1/responses/blockiprule/detail"),
    "blockdevice_list":   ("POST", "/api/xdr/v1/device/blockdevice/list"),
    "isolate_list":       ("POST", "/api/xdr/v1/responses/host/isolate/list"),
    "unisolate_host":     ("POST", "/api/xdr/v1/responses/host/unisolate"),
    "whitelist_add":      ("POST", "/api/xdr/v1/whitelists"),
    "whitelist_del":      ("POST", "/api/xdr/v1/whitelists"),  # 文档标注 DELETE 但实际 POST body
    "alert_dealstatus":   ("POST", "/api/xdr/v1/alerts/dealstatus"),               # 批量处置告警
    "incident_dealstatus": ("POST", "/api/xdr/v1/incidents/dealstatus"),           # 批量处置事件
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
        self.sess.trust_env = False  # 关键：绕过系统代理，签名请求不可走 HTTP_PROXY

    # ---- 底层 ----
    def request(self, name_or_uri: str, *, method: str | None = None,
                params: dict | None = None, body: dict | None = None,
                path_vars: dict | None = None, _retries: int = 2) -> dict:
        if name_or_uri.startswith("/"):
            uri, m = name_or_uri, (method or "POST")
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
        # 关键修复：ensure_ascii=True，中文字符会破坏 SHA256 签名
        payload = json.dumps(body, ensure_ascii=True) if body is not None else ""
        for attempt in range(_retries + 1):
            try:
                # 关键修复：Content-Type 必须在签名前注入 extra_headers
                extra_headers = {"Content-Type": "application/json"} if payload else {}
                headers = self.sig.sign_headers(m, url, params=params or {}, payload=payload,
                                                extra_headers=extra_headers)
                r = self.sess.request(m, url, headers=headers,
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
        """官方 schema（openapi_specs.json）：POST /alerts/list 结构化过滤体。pageSize 最小 5。"""
        now = int(time.time())
        body = {
            "uuIds": [], "page": page, "pageSize": size,
            "startTimestamp": now - 7 * 86400, "endTimestamp": now,
            "timeField": "lastTime", "sortField": "lastTime", "sortOrder": "desc",
            "alertDealStatus": [], "productType": ["STA"], "severities": [],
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
        return self.request("vuls_list", body={"page": page, "size": size})

    def gpt_enabled(self) -> dict:
        return self.request("gpt_enabled", method="POST", body={})

    def list_block_devices(self) -> dict:
        """查询封禁设备列表。type: AF/EDR/EDR LITE/SAAS EDR/SAAS EDR LITE"""
        return self.request("blockdevice_list",
                            body={"type": ["AF", "EDR", "EDR LITE", "SAAS EDR", "SAAS EDR LITE"]})

    def list_block_rules(self, page: int = 1, size: int = 20) -> dict:
        now = int(time.time())
        body = {
            "startTimestamp": now - 365 * 86400, "endTimestamp": now,
            "page": page, "pageSize": size,
        }
        return self.request("block_rule_list", body=body)

    # ---- 写操作（分级授权动作的实际落地）----
    def block_ip(self, ip: str, *, scope: str = "network", duration: str = "24h",
                 reason: str = "", dev_id: int = 1, dev_type: str = "AF",
                 name: str = "") -> dict:
        """封禁 IP。

        Args:
            ip: 要封禁的 IP 地址
            scope: "network"（网侧）或 "endpoint"（端侧）
            duration: 封禁时长，如 "24h", "7d", "forever"
            reason: 封禁原因（ASCII 以避免签名问题）
            dev_id: 联动设备 ID（平台默认 AF 设备 devId=1）
            dev_type: 联动设备类型（AF/EDR/STA）
            name: 规则名称
        """
        # 解析时长
        if duration == "forever":
            time_type = "forever"
            time_value, time_unit = 10, "d"
        else:
            time_type = "forever"  # 平台目前只支持 forever
            time_value, time_unit = 10, "d"
            # 尝试解析 "24h" / "7d" 格式
            try:
                num = int(duration[:-1])
                unit = duration[-1]
                if unit in ("d", "h", "m"):
                    time_value, time_unit = num, unit
            except (ValueError, IndexError):
                pass

        if not name:
            name = f"AI_block_{ip}"

        ep_name = "block_ip_network" if scope == "network" else "block_ip_endpoint"
        if scope == "network":
            body = {
                "reason": reason or "AI auto block",
                "timeType": time_type,
                "timeValue": time_value,
                "timeUnit": time_unit,
                "name": name,
                "blockIpRule": {"type": "SRC_IP", "mode": "in", "view": [ip]},
                "devices": [{"devId": dev_id, "devType": dev_type}],
            }
        else:
            body = {
                "reason": reason or "AI auto block",
                "timeType": time_type,
                "timeValue": time_value,
                "timeUnit": time_unit,
                "name": name,
                "plugIpList": [ip],
                "direction": "SRC_IP",
                "plugPort": ["any"],
                "devices": [{"devId": dev_id, "devType": dev_type}],
            }
        return self.request(ep_name, body=body)

    def unblock_ip(self, rule_id: str) -> dict:
        return self.request("unblock_ip", body={"ruleId": rule_id})

    def isolate_host(self, host_ip: str) -> dict:
        # 端侧隔离需 EDR 在线；演示环境使用 block_ip 与白名单动作
        raise NotImplementedError("端侧隔离需 EDR 在线；演示环境使用 block_ip 与白名单动作")

    def add_whitelist(self, **kw) -> dict:
        """新增白名单。

        Required: hostIp (list), reason (str)
        Optional: name, status, isHostAll, isUnlimited, timeRange, ruleList, threatSubTypeIds
        """
        body = {
            "status": kw.get("status", "enable"),
            "isHostAll": kw.get("isHostAll", False),
            "hostIp": kw.get("hostIp", ["0.0.0.0"]),
            "name": kw.get("name", "AI_whitelist"),
            "reason": kw.get("reason", "AI auto whitelist"),
            "isUnlimited": kw.get("isUnlimited", True),
            "timeRange": kw.get("timeRange", [int(time.time() * 1000), int((time.time() + 86400) * 1000)]),
            "ruleList": kw.get("ruleList", [
                {"type": "srcIp", "mode": "in", "view": ["0.0.0.0"], "isIgnorecase": True}
            ]),
            "threatSubTypeIds": kw.get("threatSubTypeIds", ["-1"]),
        }
        return self.request("whitelist_add", body=body)

    def set_alert_status(self, alert_uuids: list[str], status: int, opinion: str = "") -> dict:
        """批量处置告警。dealStatus: 1=待处置, 2=处置中, 3=处置完成"""
        return self.request("alert_dealstatus",
                            body={"uuIds": alert_uuids, "dealStatus": status,
                                  "dealComment": opinion or "AI auto triage"})
