# -*- coding: utf-8 -*-
"""烛龙流量检测引擎：Webshell 通信 / SQL 注入 / 未授权访问 多引擎检测。

设计（对标平台"安全 GPT 检测大模型"的混淆对抗叙事，纯代码可评测）：
  E1 蚁剑行为特征：随机十六进制参数名、[S]/[E] 回显标记、Windows 路径+账户回显
  E2 混淆还原引擎：URL→base64/rot13/hex/zlib 多层解码后命中命令关键词
                    （cd /d、whoami、net user、@ini_set、phpinfo、/bin/sh …）
  E3 响应侧行为预言机：响应中出现命令执行回显（uid=/win-xxx/Administrator/[S]..[E]）
  E4 SQL 注入：union/select/user()/sleep 载荷 + DB 错误/账户回显
  E5 Webshell C2 通道：Cookie 携带 base64 命令/回显（Webacoo M-cookie 模式）
  E6 未授权/弱口令：登录表单携带默认凭据

每个检测给出 {verdict, engines[], score, confidence, evidence[]}——证据片段
直接进 Blackboard 供 SuperAgent 研判与三重校验锚定（检测即取证）。
"""
from __future__ import annotations

import base64
import codecs
import json
import os
import re
import zlib
from dataclasses import dataclass, field
from urllib.parse import parse_qs, unquote_plus

from .pcap_http import HttpExchange, extract_http

# ---- 关键词库 ----
CMD_KEYWORDS = [
    "cd /d", "whoami", "net user", "net localgroup", "ipconfig", "tasklist",
    "/bin/sh", "/bin/bash", "cat /etc/passwd", "systeminfo", "quser",
    "@ini_set", "ini_set(\"display_errors", "phpinfo", "eval(base64_decode",
    "assert(", "cmd.exe", "powershell", "wscript.shell", "proc_open",
    "echo [S]", "echo [E]", "[S]&cd&", "print_r(scandir",
    # ASP/VBScript 混淆家族（xxx dog / Ex&cHr(101)&cute 拼接）
    "on error resume next", "scripttimeout", "server.createobject",
    "response.write", "chr(101)", "execute(", "createobject(",
    # JSP 家族
    "defineclass", "getruntime", "processbuilder", "java.lang.runtime",
    # Struts2/OGNL 家族（URL 解码后命中）
    "ognl.ognlcontext", "#_memberaccess", "servletactioncontext",
    "opensymphony", "default_member_access", "redirect:${", "#context",
    # Java 反序列化
    "aced0005", "invokertransformer", "getoutputstream",
]
SHELL_URI = re.compile(r"\.(php|asp|aspx|jsp|jspx)\b", re.I)
RAND_PARAM = re.compile(r"^[0-9a-f]{8,16}$")
B64 = re.compile(r"^[A-Za-z0-9+/=]{24,}$")
RESP_EXEC = [
    re.compile(r"uid=\d+\(.+?\)\s+gid=\d+"),                 # *nix id
    re.compile(r"win-[\w-]{6,}\\(administrator|[\w$]+)", re.I),  # Windows 主机\账户
    re.compile(r"Administrator|Everyone|Guests", re.I),
    re.compile(r"Windows NT [\w-]+ build \d+", re.I),
    re.compile(r"\[S\].{0,400}?\[E\]", re.S),                # 蚁剑回显定界
    re.compile(r"C:\\\\?[Uu]sers\\\\?|C:\\\\?phpstudy|/www/wwwroot|/var/www"),
    re.compile(r"root@\d+\.\d+\.\d+\.\d+|mysql_native_password", re.I),
]
SQLI_REQ = re.compile(r"union(\s|\+\s*|/\*.*?\*/|--|\+)*select|sleep\(\d+\)|benchmark\(|user\(\)|information_schema|extractvalue\(|updatexml\(", re.I)
SQLI_RESP = re.compile(r"root@[\d.]+|MariaDB|MySQL Syntax|SQLSTATE|syntax to use near", re.I)
COOKIE_C2 = re.compile(r"([A-Za-z0-9_%=/+-]{20,})")
DEF_CRED = re.compile(r"(name|user|username)=(admin|root|test|administrator)&(password|pwd|pass)=", re.I)


@dataclass
class Detection:
    path: str
    verdict: str = "benign"          # webshell | sqli | unauthorized | benign
    engines: list[str] = field(default_factory=list)
    score: float = 0.0
    confidence: float = 0.0
    evidence: list[str] = field(default_factory=list)
    exchanges: int = 0
    src_ip: str = ""
    dst_ip: str = ""

    def to_alert(self) -> dict:
        """转换为 DSP 风格告警（供 SuperAgent 消费）。"""
        sev = {"webshell": "critical", "sqli": "high", "unauthorized": "middle",
               "benign": "low"}[self.verdict]
        return {"uuid": f"nta-{abs(hash(self.path)) % 10**10}",
                "name": f"烛龙流量检测:{self.verdict}({self.engines[0] if self.engines else '?'})",
                "riskLevel": sev,
                "description": f"{self.path} 命中引擎 {self.engines}，得分 {self.score}",
                "srcIp": self.src_ip, "dstIp": self.dst_ip, "protocol": "http",
                "threatClass": "流量检测", "threatType": self.verdict,
                "analysisInfo": " | ".join(self.evidence[:3])}


# ---------- 混淆还原 ----------
def _try_decoders(s: str) -> list[str]:
    """对已 URL 解码的字符串做多通路解码，返回全部候选明文。"""
    outs = [s]
    # base64（容忍 %3D= 填充与换行）
    m = B64.match(s.strip())
    if m:
        raw = s.strip().replace(" ", "+")
        try:
            outs.append(base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8", "replace"))
        except Exception:
            pass
        try:  # base64 内层再 zlib/gzip
            b = base64.b64decode(raw + "=" * (-len(raw) % 4))
            outs.append(zlib.decompress(b).decode("utf-8", "replace"))
            outs.append(zlib.decompress(b, 16 + zlib.MAX_WBITS).decode("utf-8", "replace"))
        except Exception:
            pass
    # rot13（蚁剑 rot13 编码器：仅字母位移）
    if re.search(r"[a-zA-Z]", s) and re.search(r"@|[nN]q|cyh|qvfc|shapgvba|cuc|rire", codecs.encode(s, "rot13") + s):
        outs.append(codecs.encode(s, "rot13"))
        outs.append(codecs.encode(unquote_plus(s), "rot13"))
    # hex
    if re.fullmatch(r"[0-9a-fA-F]{20,}", s.strip()):
        try:
            outs.append(bytes.fromhex(s.strip()).decode("utf-8", "replace"))
        except Exception:
            pass
    # zlib raw（编码器 zilib_deflated）
    try:
        outs.append(zlib.decompress(s.encode("latin-1")).decode("utf-8", "replace"))
    except Exception:
        pass
    return outs


def _urldecoded_variants(s: str) -> list[str]:
    v = [s]
    cur = s
    for _ in range(3):
        nxt = unquote_plus(cur)
        if nxt == cur:
            break
        v.append(nxt)
        cur = nxt
    # %uXXXX 宽字符混淆（IIS 风格）
    if "%u" in cur.upper():
        dec = re.sub(r"%u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), cur)
        v.append(dec)
        v.append(unquote_plus(dec))
    return v


# ---------- 各引擎 ----------
def _e1_antsword(ex: HttpExchange, det: Detection):
    try:
        qs = parse_qs(ex.req_body.split("&")[0] and ex.req_body, keep_blank_values=True)
        params = [k for k in qs.keys() if k]
    except Exception:
        params = []
    rand_params = [p for p in params if RAND_PARAM.match(p)]
    if len(rand_params) >= 1 and SHELL_URI.search(ex.uri):
        det.score += 3.5
        det.engines.append("E1随机参数名")
        det.evidence.append(f"随机参数名 {rand_params[:2]} URI={ex.uri[:60]}")
    if "ant" in params and SHELL_URI.search(ex.uri):
        det.score += 2.6
        det.engines.append("E1ant参数")


def _e2_obfuscation(ex: HttpExchange, det: Detection):
    text = ex.req_body
    for var in _urldecoded_variants(text):
        # 候选1：整Body（JSON 体如 ES groovy 载荷，关键词可能在首个=之前）
        for plain in [var] + _try_decoders(var):
            hits = [k for k in CMD_KEYWORDS if k.lower() in plain.lower()]
            if hits:
                det.score += 3.0
                det.engines.append("E2混淆还原")
                det.evidence.append(f"解码后命中 {hits[:2]}：{plain[:80]!r}")
                return
        # 候选2：逐参数值解码
        for kv in var.split("&"):
            val = kv.partition("=")[2]
            if len(val) < 12:
                continue
            for plain in _try_decoders(val):
                hits = [k for k in CMD_KEYWORDS if k.lower() in plain.lower()]
                if hits:
                    det.score += 3.0
                    det.engines.append("E2混淆还原")
                    det.evidence.append(f"解码后命中 {hits[:2]}：{plain[:80]!r}")
                    return


def _e3_response_oracle(ex: HttpExchange, det: Detection):
    for pat in RESP_EXEC:
        m = pat.search(ex.resp_body)
        if m and SHELL_URI.search(ex.uri) or (m and len(ex.resp_body) < 800):
            det.score += 4.0
            det.engines.append("E3行为预言机")
            det.evidence.append(f"响应含执行回显：{m.group(0)[:60]!r}")
            return


def _e4_sqli(ex: HttpExchange, det: Detection):
    req_hit = any(SQLI_REQ.search(v) for v in _urldecoded_variants(ex.req_body) + [ex.uri])
    if req_hit:
        det.score += 2.5
        det.engines.append("E4注入载荷")
        det.evidence.append(f"SQLi 载荷：{ex.req_body[:80]!r}")
        if SQLI_RESP.search(ex.resp_body):
            det.score += 2.0
            det.engines.append("E4回显验证")
            det.evidence.append(f"DB 回显：{SQLI_RESP.search(ex.resp_body).group(0)[:40]!r}")


def _e5_cookie_c2(ex: HttpExchange, det: Detection):
    """Webshell Cookie 通道：Webacoo cm/cp/cn 三元组，值为短 base64 命令/回显。"""
    cookie = ex.req_headers.get("cookie", "") or ex.req_headers.get("set-cookie", "") or ""
    pairs = [kv.strip() for kv in cookie.split(";") if "=" in kv]
    c2_names = {"cm", "cp", "cn"}
    hits = 0
    for kv in pairs:
        k, _, v = kv.partition("=")
        v = unquote_plus(v).strip('"')
        if k.lower() in c2_names and v:
            hits += 1
            try:
                plain = base64.b64decode(v + "=" * (-len(v) % 4)).decode("utf-8", "replace")
            except Exception:
                plain = v
            if any(c in plain.lower() for c in ("id", "whoami", "uid", "uname", "cmd", "net ")):
                det.score += 3.5
                det.engines.append("E5CookieC2")
                det.evidence.append(f"Cookie命令通道 {k}={v[:20]} → {plain[:40]!r}")
                return
    if hits >= 2:                      # cm/cp/cn 结构性命中（即便值难解码）
        det.score += 2.6
        det.engines.append("E5CookieC2结构")
        det.evidence.append(f"C2 Cookie 结构命中：{cookie[:60]!r}")


def _e6_default_cred(ex: HttpExchange, det: Detection):
    if DEF_CRED.search(ex.req_body):
        det.score += 2.5
        det.engines.append("E6默认凭据")
        det.evidence.append(f"默认凭据登录：{ex.req_body[:70]!r}")


def _e7_encrypted_channel(ex: HttpExchange, det: Detection):
    """密文 C2 通道：脚本 URI + 请求多参数值为长 base64 / 响应 @$ 前缀密文（JSP AES 家族）。"""
    if not SHELL_URI.search(ex.uri):
        return
    b64_vals = 0
    try:
        qs = parse_qs(ex.req_body, keep_blank_values=True)
        for k, vs in qs.items():
            if vs and B64.match(vs[0].strip()):
                b64_vals += 1
    except Exception:
        pass
    if b64_vals >= 2:
        det.score += 2.6
        det.engines.append("E7密文通道")
        det.evidence.append(f"脚本URI多参数密文({b64_vals}个b64参数)：{ex.uri[:60]}")
    if ex.resp_body.startswith("@$") and len(ex.resp_body) > 40:
        det.score += 1.5
        det.engines.append("E7密文回显")
        det.evidence.append(f"响应@$密文前缀：{ex.resp_body[:50]!r}")


# ---------- 自动规则层（E8：自进化闭环蒸馏产物） ----------
_AUTO_RULES_PATH = os.path.join(os.path.dirname(__file__), "..", "knowledge", "auto_rules.json")
_AUTO_RULES: list[dict] = []


def _load_auto_rules() -> list[dict]:
    global _AUTO_RULES
    if not _AUTO_RULES and os.path.exists(_AUTO_RULES_PATH):
        try:
            with open(_AUTO_RULES_PATH, encoding="utf-8") as f:
                _AUTO_RULES = json.load(f)[:20]
        except Exception:
            _AUTO_RULES = []
    return _AUTO_RULES


def _e8_auto_rules(ex: HttpExchange, det: Detection):
    for rule in _load_auto_rules():
        try:
            if rule.get("kind") == "regex":
                pat = re.compile(rule["value"])
                hit = bool(pat.search(ex.req_body) or pat.search(ex.uri)
                          or any(pat.search(v) for v in _urldecoded_variants(ex.req_body)))
            else:
                low_targets = " ".join(_urldecoded_variants(ex.req_body)) + " " + ex.uri
                hit = str(rule["value"]).lower() in low_targets.lower()
            if hit:
                det.score += float(rule.get("weight", 2.0))
                det.engines.append(f"E8:{rule['name'][:12]}")
                det.evidence.append(f"自进化规则[{rule['name']}]：{rule.get('reason', '')[:60]}")
                return
        except re.error:
            continue


_ENGINES = [_e1_antsword, _e2_obfuscation, _e3_response_oracle, _e4_sqli,
            _e5_cookie_c2, _e6_default_cred, _e7_encrypted_channel, _e8_auto_rules]


def detect_pcap(path: str, threshold: float = 2.5) -> Detection:
    det = Detection(path=path)
    try:
        exs = extract_http(path)
    except Exception as e:
        det.evidence.append(f"解析失败: {e}")
        return det
    det.exchanges = len(exs)
    # 盲注行为特征：同路径同首参的高频探测（布尔/时间盲注）
    probe: dict[str, int] = {}
    for e in exs:
        prefix = e.uri.split("&")[0].rsplit("=", 1)[0][:80]
        probe[prefix] = probe.get(prefix, 0) + 1
    max_probe = max(probe.values(), default=0)
    for ex in exs[:40]:
        if not det.src_ip and ex.src:
            det.src_ip, det.dst_ip = ex.src, ex.dst
        before = det.score
        for eng in _ENGINES:
            eng(ex, det)
        if det.score - before >= threshold:
            break            # 已达阈值即收敛，控时
    if max_probe >= 25 and det.score < threshold:
        det.score += 2.6
        det.engines.append("E4盲注行为")
        det.evidence.append(f"同参数高频探测 {max_probe} 次（盲注特征）")
    if det.score >= threshold:
        sqli_w = any(e.startswith("E4") for e in det.engines)
        unauth_w = any(e.startswith("E6") for e in det.engines)
        ws_w = any(e.startswith(("E1", "E2", "E3", "E5")) for e in det.engines)
        det.verdict = "sqli" if sqli_w and not ws_w else ("unauthorized" if unauth_w and not ws_w else "webshell")
        det.confidence = min(0.95, 0.5 + det.score * 0.06)
    det.evidence = det.evidence[:6]
    return det


def family_of(path: str) -> str:
    """从数据集文件名提取家族（标签）。"""
    name = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if name.startswith(("antsword", "antword")):
        return "antsword-webshell"
    if "webacoo" in name:
        return "webacoo-webshell"
    if "webshell" in name:
        return "webshell-other"
    if name.endswith(".json.pcap") or ".json." in name:
        return "json-attack(注入类)"
    if "struts" in name or "elasticsearch" in name or "confluence" in name or "rce" in name:
        return "已知CVE利用"
    if "未授权" in name:
        return "未授权访问"
    return "other"
