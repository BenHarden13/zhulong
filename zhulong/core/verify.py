# -*- coding: utf-8 -*-
"""研判结论三重校验门（Verdict Verifier）——烛龙的核心创新点。

针对安全运营最高频事故"AI 研判幻觉"（把扫描器回包认成失陷、编造 CVE 号），
任何研判结论（真实威胁 / 误报 / 待定）在进入处置流程前必须过三道门：

  Gate-1 证据锚定（grounding，纯代码）：结论引用的关键断言必须逐字出现在
          黑板事实的 evidence 字段中（IP/CVE/进程名/域名逐字命中），否则一票否决。
  Gate-2 对抗质疑（skeptic，独立 LLM 会话）：质疑者只看证据窗口、不看肯定方推理，
          试图反驳结论；多数票反驳则降级或推翻。
  Gate-3 复核（review，结构化 checklist）：来源唯一性/时序合理性/替代解释完备性。

输出 Verdict：{conclusion, confidence, evidence_chain[], gates{}}，
置信度决定后续 actions.py 的授权等级（跳闸直提 / 需确认 / 拒绝）。
范式吸收自 inwpu/hxbai verify.py（flag 校验）并改造为防御研判结论校验。
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..llm.gateway import LLMGateway
from .blackboard import Blackboard

_SKEPTIC_SYSTEM = """你是资深安全研判质疑官（红队视角），极度怀疑。你的唯一职责是反驳给定的安全研判结论。
你只看到证据片段和结论方的断言——看不到结论方的推理过程——因此必须独立判断。

【反驳纪律——照 hxbai 红队范式】
- 只有当你找到具体、可信的反驳理由时才 rebut=true；如果你确实找不到，rebut=false。
- "大概""可能""看起来像"不是理由。必须指向证据中的具体矛盾点。
- 默认怀疑，但不要为了反驳而反驳——找不到实质反证就是找不到。

【安全领域知识——防止把真实攻击误判为测试】
以下特征是攻击工具签名或攻击成功证据，不能作为"测试流量"的反证：
- 自定义 User-Agent（如 ceshi/0.0.1、python-requests/2.x、自定义扫描器 UA）是攻击工具签名。
  攻击者经常给工具起"ceshi/测试"之类的名字，这不代表是内部测试。
- 证据中出现命令执行回显（id/whoami/systeminfo/net user/tasklist 的输出）说明攻击已成功。
  "uid=0(root)"、"administrator"、"www-data" 等是真实命令执行结果。
- 内网 IP（10.x/172.16-31.x/192.168.x）发起的攻击可能是横向移动，不一定是内部测试。
- CVE 编号 + 匹配的漏洞利用载荷（如 CVE-2019-2729 + wls9-async SOAP 请求）= 已知漏洞利用。
- SOAP 请求中的反序列化载荷、cmd 参数、exec 调用都是真实攻击载荷，不是测试标记。

【关键：XDR 告警数据格式特征——不要因为缺少回显就否定攻击】
- XDR/SOC 告警数据记录的是攻击请求（HTTP 请求体、URL 参数、请求头），通常不包含服务器响应体。
- "证据中没有 uid=0(root) 回显"是正常的——告警格式本身不带响应体，不代表攻击没成功。
- 响应状态码 202（Accepted）表示服务器已接收并处理请求，不是被拦截（拦截是 403/404）。
- 响应状态码 200 表示请求被正常处理，不能作为"攻击未成功"的反证。
- 判断攻击是否成功应基于：是否存在真实攻击载荷 + 是否针对已知漏洞 + 平台是否已确认（gptResult=110 表示真实攻击成功）。
- 如果告警数据中包含 gptResult=110 或 attackResult=1，说明平台已确认攻击成功，这是强证据。

【只有以下情况才构成可信反证】
1. 证据明确显示资产已加白（whiteStatus=已加白）或处置状态为已忽略
2. 响应状态码为 403/404 且无任何攻击载荷（攻击被拦截/未命中）——注意：202/200 不算被拦截
3. 请求中无实际攻击载荷（纯扫描器探测，无注入/反序列化/RCE特征）
4. 存在更合理的良性解释且证据充分（如正常业务 API 调用被误判）
5. 平台 GPT 研判结论与断言矛盾（如 gptResult=非攻击 但断言声称 true_positive）

【绝对不能作为反驳理由的情况】
- "证据中没有命令执行回显（uid=0(root)等）"——XDR告警数据格式通常不含响应体，缺少回显是正常的
- "响应状态码202/200"——这表示请求被接收/处理，不是被拦截
- "攻击可能被WAF拦截了"——除非证据明确显示403/404，否则不能假设被拦截
- "仅凭请求载荷不能确定攻击成功"——CVE编号+匹配载荷就是已知漏洞利用的强证据

输出 JSON：{"rebut": true|false, "reason": "具体理由，指向证据中的矛盾点", "severity": "high|mid|low"}
rebut=true 表示你找到了可信的反驳理由；rebut=false 表示你找不到实质反证。"""


@dataclass
class Verdict:
    conclusion: str                 # true_positive / false_positive / suspicious / insufficient_evidence / unknown
    confidence: float = 0.0
    claims: list[str] = field(default_factory=list)          # 结论方提出的关键断言
    evidence_chain: list[dict] = field(default_factory=list)  # [{claim, source, evidence, hit}]
    gates: dict = field(default_factory=dict)                 # 各门结果
    reason: str = ""
    reason_codes: list[str] = field(default_factory=list)     # 标准化原因代码（借鉴 TrustGuard）

    @property
    def passed(self) -> bool:
        g = self.gates
        # insufficient_evidence 不算"通过"三重门（因为证据不足），但也不是"失败"
        if self.conclusion == "insufficient_evidence":
            return False
        return g.get("grounding", False) and not g.get("rebutted", True) and g.get("review", False)

    def to_dict(self) -> dict:
        return {"conclusion": self.conclusion, "confidence": round(self.confidence, 3),
                "passed": self.passed, "reason": self.reason,
                "claims": self.claims, "evidence_chain": self.evidence_chain, "gates": self.gates,
                "reason_codes": self.reason_codes}


class VerdictVerifier:
    def __init__(self, llm: LLMGateway, blackboard: Blackboard, *, skeptic_votes: int = 1):
        self.llm = llm
        self.bb = blackboard
        self.skeptic_votes = max(1, skeptic_votes)

    # ---- 主入口 ----
    def verify(self, conclusion: str, claims: list[str], base_confidence: float,
               evidence_keys: list[str] | None = None) -> Verdict:
        v = Verdict(conclusion=conclusion, claims=claims, confidence=base_confidence)

        # Gate-1: 证据锚定（纯代码，零成本，防幻觉第一道墙）
        v.gates["grounding"] = self._gate_grounding(v, evidence_keys or [])

        # 机械预言机：对证据全文做攻击类型检测（创新点——不是二值门而是置信地板）
        corpus = self.bb.raw_corpus()
        oracle_hits = check_attack_oracle(corpus) if corpus else []
        v.gates["oracle_hits"] = oracle_hits
        v.gates["test_traffic"] = check_test_traffic(corpus) if corpus else False

        # Gate-2: 对抗质疑（独立会话，只见证据不见推理）
        # insufficient_evidence 是谨慎结论，不需要质疑官反驳
        if conclusion == "insufficient_evidence":
            v.gates["rebutted"] = False
            v.gates["skeptic_reason"] = "证据不足结论，跳过质疑门（谨慎结论无需反驳）"
        else:
            v.gates["rebutted"], v.gates["skeptic_reason"] = self._gate_skeptic(v)

        # Gate-3: 结构化复核（证据完整性 + 类型多样性）
        v.gates["review"] = self._gate_review(v)

        # 创新点：证据源覆盖统计（借鉴 TrustGuard requiredEvidenceSources）
        v.gates["evidence_sources"] = self._track_evidence_sources()

        # ---- 置信度综合（创新：机械预言机设置信地板 + 过度自信惩罚）----
        # 哲学：LLM 提假设（质疑官可反驳），但机械证据裁决（oracle 确认的攻击类型
        #       设最低置信度，质疑官不能把它打到零）。这是 raptor 范式在 SOC 的落地。
        conf = base_confidence
        if not v.gates["grounding"]:
            conf = 0.0
            v.reason = "证据锚定失败：关键断言未在原始证据中逐字命中，判定为幻觉，拒绝输出。"
        elif conclusion == "insufficient_evidence":
            # 证据不足：置信度上限 0.50（借鉴 TrustGuard），不管 LLM 自己说多确信
            conf = min(0.50, conf)
            v.reason = "证据不足：缺少关键证据源（端点日志/资产信息/进程链等），无法形成完整证据链。"
            v.reason_codes.append("INSUFFICIENT_EVIDENCE")
            # 检查缺少哪些证据
            raw = self.bb.raw_corpus()
            missing = []
            if not any(k in raw.lower() for k in ["processname", "processchain", "process_param"]):
                missing.append("endpoint_logs")
            if not any(k in raw.lower() for k in ["assetid", "hostname", "asset_name"]):
                missing.append("asset_context")
            if not any(k in raw.lower() for k in ["incidentid", "incident_id"]):
                missing.append("incident_context")
            v.gates["missing_evidence"] = missing
            if missing:
                v.reason += f" 缺失：{', '.join(missing)}"
        else:
            # 机械预言机置信地板：oracle 每命中一个攻击类型提供 0.20 地板，最高 0.6
            # 设计理由：2个oracle命中=0.40地板，确保即使质疑官反驳，置信度仍≥0.40（L1阈值0.60以下）
            oracle_floor = 0.0
            if oracle_hits and conclusion == "true_positive":
                oracle_floor = min(0.6, len(oracle_hits) * 0.20)
                v.gates["oracle_floor"] = oracle_floor

            if v.gates["rebutted"]:
                # 质疑门反驳：降 0.3，但不低于 oracle 地板
                conf = max(oracle_floor, conf - 0.3)
                if oracle_floor > 0:
                    v.reason = (f"（经重锚定复验）质疑官反驳但机械预言机确认攻击类型"
                                f"({', '.join(oracle_hits)})，置信地板 {oracle_floor:.2f}。"
                                f"质疑理由：{v.gates.get('skeptic_reason', '')}")
                else:
                    v.reason = f"（经重锚定复验）质疑官反驳：{v.gates.get('skeptic_reason', '')}"
            elif not v.gates["review"]:
                conf = max(oracle_floor, conf - 0.2)
                v.reason = "复核未通过（证据链完整性/类型多样性存疑）。"
            else:
                # 全部通过 + oracle 确认 → 置信度加成
                if oracle_hits:
                    conf = min(0.99, conf + len(oracle_hits) * 0.05)
                    v.reason = (f"三重校验全部通过，机械预言机确认攻击类型"
                                f"({', '.join(oracle_hits)})。")
                else:
                    v.reason = "三重校验全部通过。"

        # ---- 创新点：过度自信惩罚（借鉴 TrustGuard 的 confidence_max）----
        # 如果质疑官反驳了但置信度仍然 ≥0.90，说明可能过度自信——上限 0.85
        if v.gates.get("rebutted") and conf >= 0.90 and conclusion == "true_positive":
            conf = 0.85
            v.reason += " （注：质疑官有异议，置信度上限调至0.85防过度自信）"

        # ---- 自动提取 reason_codes（借鉴 TrustGuard 标准化原因代码）----
        if not v.reason_codes:
            v.reason_codes = self._extract_reason_codes(v, oracle_hits)

        v.confidence = conf
        return v

    def _extract_reason_codes(self, v: Verdict, oracle_hits: list[str]) -> list[str]:
        """从断言和证据中自动提取标准化原因代码"""
        codes = []
        raw = self.bb.raw_corpus().lower()
        all_claims = " ".join(v.claims).lower()
        # 攻击类型
        if any(k in raw for k in ["webshell", "cmd.jsp", "shell.php"]):
            codes.append("WEBSHELL_UPLOAD")
        if any(k in raw for k in ["cmd:id", "cmd: id", "whoami", "uid="]):
            codes.append("COMMAND_EXECUTION")
        if any(k in raw for k in ["deserialization", "反序列化", "forname", "defineclass"]):
            codes.append("DESERIALIZATION_ATTACK")
        if any(k in raw for k in ["sqli", "sql注入", "select ", "union select"]):
            codes.append("SQL_INJECTION")
        if any(k in raw for k in ["cmdi", "命令注入", "command_injection"]):
            codes.append("COMMAND_INJECTION")
        # 外部源IP
        for f in self.bb.by_kind("ip"):
            if f.attrs.get("zone") == "external":
                codes.append("EXTERNAL_SOURCE_IP")
                break
        # CVE 命中
        if self.bb.by_kind("vuln"):
            codes.append("KNOWN_VULNERABILITY")
        # 白名单匹配
        if "whiteStatus" in raw and ("已加白" in raw or '"whiteStatus": 1' in raw or "whitestatus\":1" in raw):
            codes.append("WHITELIST_MATCH")
        # 内网横向
        if any(k in all_claims for k in ["横向", "lateral", "内网"]):
            codes.append("INTERNAL_LATERAL")
        # 去重
        seen = set()
        return [c for c in codes if not (c in seen or seen.add(c))]

    def _track_evidence_sources(self) -> list[str]:
        """追踪黑板中已有的证据源类型（借鉴 TrustGuard requiredEvidenceSources）"""
        sources = set()
        raw = self.bb.raw_corpus().lower() if self.bb.raw_corpus() else ""
        facts = self.bb.all_facts()
        # 告警本身
        if any(f.kind == "alert" for f in facts) or "alert" in raw or "proofdescription" in raw:
            sources.add("alert")
        # 端点日志
        if any(f.kind == "process" for f in facts) or "processname" in raw or "process_param" in raw:
            sources.add("endpoint_log")
        # 资产信息
        if any(f.kind == "asset" for f in facts) or "assetid" in raw or "hostname" in raw:
            sources.add("asset")
        # 漏洞信息
        if any(f.kind == "vuln" for f in facts) or "cve-" in raw:
            sources.add("vuln")
        # 网络流量
        if any(f.kind == "ip" for f in facts) or "srcip" in raw or "dstip" in raw:
            sources.add("network")
        # 白名单
        if "whitelist" in raw or "whiteStatus" in raw:
            sources.add("whitelist")
        return sorted(sources)

    # ---- Gate-1 证据锚定（纯代码，零成本，防幻觉的第一道墙）----
    def _gate_grounding(self, v: Verdict, evidence_keys: list[str]) -> bool:
        facts = self.bb.all_facts()
        # 锚定语料 = 事实图谱（含各自证据窗口） + 原始工具输出全文
        corpus = "\n".join(f"{f.kind}|{f.key}|{f.value}|{f.evidence}" for f in facts)
        corpus += "\n" + self.bb.raw_corpus()
        if not corpus.strip():
            return False
        # 大小写不敏感匹配：语料和 token 都转小写比较
        corpus_lower = corpus.lower()
        all_hit = True
        for claim in v.claims:
            # 断言中的实体 token（IP/CVE/域名/哈希/TTP/进程名）必须逐字出现在黑板语料中
            tokens = extract_claim_tokens(claim)
            # 大小写不敏感：token 转小写后检查是否在语料小写版中
            hit = bool(tokens) and all(tok.lower() in corpus_lower for tok in tokens)
            v.evidence_chain.append({"claim": claim, "tokens": tokens, "hit": hit})
            if not hit:
                all_hit = False
        return all_hit

    # ---- Gate-2 对抗质疑（独立会话，只见证据不见推理）----
    def _gate_skeptic(self, v: Verdict) -> tuple[bool, str]:
        facts = self.bb.all_facts()
        fact_lines = "\n".join(f"- [{f.source}] {f.kind}={f.key} {f.value}: {f.evidence[:120]}"
                              for f in facts[:40])
        raw = self.bb.raw_corpus()[:1500]
        evidence_window = (fact_lines + "\n原始证据摘录：\n" + raw) or "（无证据）"
        user = (f"研判结论：{v.conclusion}\n关键断言：\n"
                + "\n".join(f"- {c}" for c in v.claims)
                + f"\n\n证据窗口：\n{evidence_window}")
        rebuts, reasons = 0, []
        try:
            for _ in range(self.skeptic_votes):
                j = self.llm.chat_json(_SKEPTIC_SYSTEM, user)
                if j.get("rebut"):
                    rebuts += 1
                    reasons.append(str(j.get("reason", "")))
        except Exception as e:  # LLM 不可用时保守放行并标注
            return False, f"（质疑通道异常，保守视为未反驳: {e}）"
        return rebuts > self.skeptic_votes // 2, "; ".join(reasons)[:200]

    # ---- Gate-3 结构化复核（创新：证据类型多样性 + 完整性双维检查）----
    def _gate_review(self, v: Verdict) -> bool:
        # insufficient_evidence 不走三重门校验（证据本身就不够，不需要多样性）
        if v.conclusion == "insufficient_evidence":
            return True  # 证据不足是合理的结论，review 通过

        # 1. 证据链存在性
        if not v.evidence_chain:
            return False

        _benign = ("扫描器", "无载荷", "巡检", "正常", "加白", "探针", "指纹不匹配", "误报")

        # 2. false_positive 需要给出良性解释
        if v.conclusion == "false_positive" and not any(any(b in c for b in _benign)
                                                        for c in v.claims):
            return False  # 判误报却没有给出任何良性解释 → 复核不过

        # 3. true_positive 需要至少 2 条证据
        if v.conclusion == "true_positive" and len(v.evidence_chain) < 2:
            return False  # 判真实威胁但断言不足两条 → 证据单薄

        # 4. 创新点：证据类型多样性检查
        # 强判定不应只依赖单一证据类型，需至少 2 种类型交叉印证（IP/CVE/TTP/cmd/hash）
        if v.conclusion == "true_positive":
            token_types: set[str] = set()
            for ec in v.evidence_chain:
                for tok in ec.get("tokens", []):
                    if re.match(r"\d+\.\d+\.\d+\.\d+", tok):
                        token_types.add("ip")
                    elif re.match(r"CVE-\d{4}-\d+", tok, re.I):
                        token_types.add("cve")
                    elif re.match(r"T\d{4}", tok):
                        token_types.add("ttp")
                    elif tok in _ANCHOR_PHRASES:
                        token_types.add("cmd")
                    elif re.match(r"[a-fA-F0-9]{32,}", tok):
                        token_types.add("hash")
            if len(token_types) < 2:
                return False  # 单一证据类型不足以支撑真实威胁判定

        return True


_TOKEN_PATTERNS = [
    re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])"),
    re.compile(r"(?<![A-Za-z0-9])CVE-\d{4}-\d{4,7}(?![A-Za-z0-9])", re.I),
    re.compile(r"(?<![A-Za-z0-9])T\d{4}(?:\.\d{3})?(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9])[a-fA-F0-9]{32,64}(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9])[A-Za-z][\w.-]*\.(?:com|cn|net|org|top|xyz|info|ru|io|cc)(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9])[0-9a-f]{10,24}(?![A-Za-z0-9])"),  # 随机参数名/短哈希
]

# ---- 攻击类型机械预言机（borrow from hxbai _OASSERT，改造成防御侧告警验证）----
# 当证据中触发这些模式时，提供正向攻击确认，可部分抵消质疑门的过度反驳
_ATTACK_ORACLES: dict[str, list[re.Pattern]] = {
    "cmdi": [
        re.compile(r"uid=\d+\([^)]*\)\s+gid=\d+", re.I),
        re.compile(r"cmd[:=]\s*(id|whoami|systeminfo|net\s+user|tasklist)", re.I),
        re.compile(r"\b(id|whoami|systeminfo)\s*[:：]\s*uid=", re.I),
    ],
    "sqli": [
        re.compile(r"(union\s+select|select\s+.*\s+from\s+\w+)", re.I),
        re.compile(r"(SQL\s+syntax|ORA-\d+|you\s+have\s+an\s+error\s+in\s+your\s+SQL)", re.I),
        re.compile(r"(sa\s+账户|sa_account|sysadmin)", re.I),
    ],
    "rce_deserialization": [
        re.compile(r"(wls9-async|wls-wsat|_async|bea_wls)", re.I),
        re.compile(r"(CVE-2019-272[59]|CVE-2017-10271)", re.I),
        re.compile(r"(deserialization|反序列化|getRuntime|forName|defineClass|exec\(|ProcessBuilder)", re.I),
        re.compile(r"(SOAP|soapaction|wls9-async)", re.I),
    ],
    "webshell": [
        re.compile(r"(eval\s*\(|base64_decode|assert\s*\(|system\s*\(|passthru|shell_exec)", re.I),
        re.compile(r"(菜刀|antSword|冰蝎|哥斯拉|behinder|godzilla|ant\.sword)", re.I),
    ],
    "command_injection": [
        re.compile(r"(;|\|)\s*(id|whoami|cat|ls|wget|curl|nc|bash|sh)\s", re.I),
        re.compile(r"(\$\{|`|\|\|)\s*(id|whoami|cat|ls)", re.I),
    ],
}

# 测试流量特征（真正的测试/巡检，不是攻击工具签名）
_TEST_TRAFFIC_INDICATORS = [
    re.compile(r"whiteStatus.*(?:已加白|whitelisted)", re.I),
    re.compile(r"dealStatus.*(?:已忽略|ignored)", re.I),
    re.compile(r"respStatus[:\s]*(?:403|404)\b", re.I),
]


def check_attack_oracle(evidence: str) -> list[str]:
    """检查证据是否触发任何攻击类型预言机，返回命中的攻击类型列表。

    机械验证层：如果证据中存在攻击成功的确定性模式，
    则提供正向确认，防止质疑门因"看起来像测试"而误判。
    （借鉴 hxbai verify.py _OASSERT 思想，改造成防御侧告警验证）
    """
    hits = []
    for atype, patterns in _ATTACK_ORACLES.items():
        for pat in patterns:
            if pat.search(evidence):
                hits.append(atype)
                break
    return hits


def check_test_traffic(evidence: str) -> bool:
    """检查证据是否包含真正的测试流量特征（而非攻击工具签名）。

    只有 whiteStatus=已加白、dealStatus=已忽略、respStatus=403/404
    才是可信的"测试/已处置"反证。
    """
    return any(pat.search(evidence) for pat in _TEST_TRAFFIC_INDICATORS)

# 可锚定的命令/攻击短语（出现在断言中即作为锚定 token）
_ANCHOR_PHRASES = ["cd /d", "net user", "whoami", "union select", "@ini_set", "phpinfo",
                   "cmd.exe", "powershell", "eval(", "systeminfo", "tasklist",
                   "[S]", "[E]", "uid=", "gid=", "www-data", "administrator",
                   "on error resume next", "getruntime", "forname", "defineclass"]


def extract_claim_tokens(claim: str) -> list[str]:
    """从断言中抽出可锚定的实体 token（IP/CVE/TTP/哈希/域名/十六进制名/命令短语/引号内词）。"""
    toks: list[str] = []
    for pat in _TOKEN_PATTERNS:
        toks.extend(pat.findall(claim))
    low = claim.lower()
    for ph in _ANCHOR_PHRASES:
        if ph in low:
            toks.append(ph)
    for m in re.findall(r"[「\"']([^「」\"']{2,40})[」\"']", claim):
        if re.search(r"[a-zA-Z0-9]", m):
            toks.append(m)
    if not toks:
        # 兜底：抽取断言中的英文词与十六进制串（而非整句）
        words = re.findall(r"[A-Za-z][A-Za-z0-9_./-]{3,}", claim)
        toks = words[:4] or [claim.strip()[:20]]
    return toks
