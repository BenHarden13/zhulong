# -*- coding: utf-8 -*-
"""离线演示客户端：与 XDRClient 同接口，内置 NTA 数据集风格的仿真数据。

用途：① 未配置联动码时的开发/演示兜底（稳定性：任何环境都能跑通全链路）
      ② tests/ 与 eval/ 的固定测试夹具。数据字段结构对齐 DSP 外发规范。
"""
from __future__ import annotations

import json
import time

_ALERTS = [
    {"uuid": "a1f0-demo-0001", "name": "加密Webshell通信-蚁剑(AntSword)", "riskLevel": "critical",
     "description": "检测到蚁剑PHP Base64加密webshell通信", "srcIp": "203.0.113.66",
     "dstIp": "10.10.3.21", "dstPort": "8080", "protocol": "http",
     "threatClass": "黑客工具", "threatType": "WebShell", "occurTimestamp": int(time.time()) - 600,
     "analysisInfo": "请求体含随机前缀分隔符+base64命令封装，响应体为结构化命令输出"},
    {"uuid": "a1f0-demo-0002", "name": "端口扫描", "riskLevel": "low",
     "description": "检测到对外网关的少量端口探测", "srcIp": "198.51.100.9",
     "dstIp": "10.10.1.8", "dstPort": "22,3389,8080", "protocol": "tcp",
     "threatClass": "扫描行为", "threatType": "端口扫描", "occurTimestamp": int(time.time()) - 3600,
     "analysisInfo": "nmap风格SYN探测，无载荷命中，无响应回显"},
    {"uuid": "a1f0-demo-0003", "name": "Weblogic组件漏洞利用", "riskLevel": "high",
     "description": "检测到Weblogic反序列化利用尝试", "srcIp": "192.0.2.31",
     "dstIp": "10.10.4.77", "dstPort": "7001", "protocol": "http",
     "threatClass": "漏洞利用", "threatType": "反序列化", "occurTimestamp": int(time.time()) - 1200,
     "analysisInfo": "POST /wls-wsat/CoordinatorPortType，载荷含ysoserial特征"},
]

_PROOFS = {
    "a1f0-demo-0001": {"uuid": "a1f0-demo-0001",
                       "http": {"url": "http://10.10.3.21:8080/uploads/avatar.php",
                                "requestBody": "POST cd0e1b=x%2B%2Fv8C...（base64封装的system命令）",
                                "responseBody": "uid=33(www-data) gid=33(www-data) groups=33(www-data)",
                                "status": "200"},
                       "process": {"host": "10.10.3.21", "pid": 4812, "name": "apache2",
                                   "cmdline": "/usr/sbin/apache2 -f /var/www/uploads/avatar.php",
                                   "parent": "systemd(1)"},
                       "timeline": ["T+0s 外网IP 203.0.113.66 首次POST", "T+35s 命令执行回显 uid=33",
                                    "T+90s 第二次POST 读取 /etc/passwd"]},
    "a1f0-demo-0002": {"uuid": "a1f0-demo-0002",
                       "pcap": {"syn_only": True, "ports": [22, 3389, 8080], "payload": None},
                       "timeline": ["T+0s SYN 探测 3 个端口", "无后续连接建立"]},
    "a1f0-demo-0003": {"uuid": "a1f0-demo-0003",
                       "http": {"url": "http://10.10.4.77:7001/wls-wsat/CoordinatorPortType",
                                "requestBody": "（ysoserial CommonsCollections5 序列化载荷）",
                                "responseBody": "404 Not Found", "status": "404"},
                       "asset": {"ip": "10.10.4.77", "component": "Nginx 1.24（无Weblogic组件）"},
                       "timeline": ["T+0s POST 反序列化载荷", "T+1s 404，组件指纹不匹配"]},
}

_INCIDENTS = {"inc-demo-0001": {
    "ip": [{"entity": "203.0.113.66", "type": "外网攻击IP", "country": "境外"},
           {"entity": "10.10.3.21", "type": "受害资产"}],
    "process": [{"entity": "apache2(4812)", "host": "10.10.3.21", "user": "www-data"}],
    "host": [{"entity": "10.10.3.21", "owner": "市场部-张三", "level": "重要"}],
    "dns": [{"entity": "cdn.update-svc.top", "type": "疑似C2域名"}],
    "file": [{"entity": "/var/www/uploads/avatar.php", "hash": "e3b0c44298fc1c149afbf4c8996fb924"}],
    "innerip": [{"entity": "10.10.3.21"}],
}}


class DemoXDRClient:
    """接口对齐 XDRClient；写操作返回 dry-run 风格结果。"""

    dry = True

    def request(self, name_or_uri, **_kw):
        return {"code": 0, "message": "demo"}

    def list_alerts(self, page=1, size=20, filters=None):
        data = _ALERTS
        lv = (filters or {}).get("riskLevel")
        if lv:
            data = [a for a in _ALERTS if a["riskLevel"] == lv]
        return {"code": 0, "message": "success", "data": {"list": data[(page - 1) * size:page * size],
                                                          "total": len(data)}}

    def alert_proof(self, uuid):
        return {"code": 0, "data": _PROOFS.get(uuid, {"uuid": uuid, "note": "无举证"})}

    def incident_entities(self, uuid, kind="ip"):
        return {"code": 0, "data": {"list": _INCIDENTS.get(uuid, {}).get(kind, [])}}

    def incident_proof(self, uuid):
        return {"code": 0, "data": {"storyline": "外网IP→上传目录webshell→命令执行回显→横向探测内网"}}

    def list_vuls(self, page=1, size=20):
        return {"code": 0, "data": {"list": [
            {"cveId": "CVE-2025-21882", "name": "Weblogic反序列化", "ip": "10.10.4.77",
             "vpt": 8.9, "fixSuggestion": "补丁 CPU2025Jan"},
            {"cveId": "CNVD-2025-10211", "name": "Nginx越界读取", "ip": "10.10.4.77",
             "vpt": 4.2, "fixSuggestion": "升级1.25+"}], "total": 2}}

    def gpt_enabled(self):
        return {"code": 0, "data": {"enabled": True}}

    # 写接口（demo 全部返回 dry-run 语义）
    def block_ip(self, ip, **kw):
        return {"code": 0, "message": "demo dry-run", "data": {"dry_run": True, "id": f"rule-{ip}"}}

    def unblock_ip(self, rule_id):
        return {"code": 0, "message": "demo dry-run", "data": {"dry_run": True}}

    def isolate_host(self, host_ip):
        raise NotImplementedError("端侧隔离需 EDR 在线；演示环境使用 block_ip 与白名单动作")

    def add_whitelist(self, **kw):
        return {"code": 0, "message": "demo dry-run", "data": {"dry_run": True, "id": "wl-1"}}

    def set_alert_status(self, uuids, status, opinion=""):
        return {"code": 0, "message": "demo dry-run",
                "data": {"dry_run": True, "uuids": uuids, "status": status}}
