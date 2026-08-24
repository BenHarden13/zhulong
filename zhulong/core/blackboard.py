# -*- coding: utf-8 -*-
"""事实黑板（Blackboard）：调查过程的带来源标注事实图谱。

设计要点（吸收 inwpu/hxbai blackboard 范式，领域换成防御侧研判）：
- 每条事实必须携带 source（工具名 + 接口 + 原始证据片段）——证据链优先，结论可回溯
- 正则抽取器从 XDR 返回的 JSON/文本中自动提取 IOC/资产/进程/账号事实
- 事实按实体（ip/domain/host/account/process）聚合，支撑多跳关联（流量→端点→身份）
"""
from __future__ import annotations

import json
import re
import threading
import time
from dataclasses import dataclass, field, asdict
from typing import Any

KINDS = ("ip", "domain", "hash", "host", "account", "process", "alert", "incident",
         "vuln", "timeline", "note")

_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_DOMAIN = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)"
                     r"(?:com|cn|net|org|top|xyz|info|ru|io|cc|vip|club|online|site)\b")
_MD5 = re.compile(r"\b[a-fA-F0-9]{32}\b")
_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
_TTP = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_INTERNAL_NET = re.compile(r"\b(?:10\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.)")


@dataclass
class Fact:
    kind: str                       # KINDS 之一
    key: str                        # 实体值（ip / domain / account …）
    value: str = ""                 # 补充信息
    source: str = ""                # 来源：工具/接口名
    evidence: str = ""              # 原始证据片段（截断）
    confidence: float = 0.8
    ts: float = field(default_factory=time.time)
    attrs: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


class Blackboard:
    def __init__(self, raw_keep: int = 20, raw_limit: int = 4000):
        self._facts: list[Fact] = []
        self._by_key: dict[str, list[int]] = {}
        self._raw: list[str] = []          # 原始工具输出存档（grounding 全文锚定用）
        self._raw_keep = raw_keep
        self._raw_limit = raw_limit
        self._lock = threading.Lock()

    # ---- 写 ----
    def add(self, fact: Fact) -> bool:
        """去重添加：同 kind+key+value 已存在则合并 attrs 返回 False。"""
        with self._lock:
            for idx in self._by_key.get(fact.key, []):
                old = self._facts[idx]
                if old.kind == fact.kind and old.value == fact.value:
                    old.attrs.update(fact.attrs)
                    old.confidence = max(old.confidence, fact.confidence)
                    return False
            self._facts.append(fact)
            self._by_key.setdefault(fact.key, []).append(len(self._facts) - 1)
            return True

    def add_raw(self, text: str, source: str, *, max_evidence: int = 160) -> int:
        """从工具原始输出中自动抽取事实，返回新增条数。同时存档原文供全文锚定。"""
        with self._lock:
            self._raw.append(text[:self._raw_limit])
            if len(self._raw) > self._raw_keep:
                self._raw.pop(0)
        n = 0
        sample = text[:400]
        for m in set(_IPV4.findall(text)):
            if _INTERNAL_NET.match(m):
                n += self.add(Fact("ip", m, "内网地址", source, sample, attrs={"zone": "internal"}))
            else:
                n += self.add(Fact("ip", m, "外网地址", source, sample, attrs={"zone": "external"}))
        for m in set(_DOMAIN.findall(text)):
            n += self.add(Fact("domain", m, "", source, sample))
        for m in set(_MD5.findall(text)):
            n += self.add(Fact("hash", m.lower(), "md5", source, sample))
        for m in set(_SHA256.findall(text)):
            n += self.add(Fact("hash", m.lower(), "sha256", source, sample))
        for m in set(_CVE.findall(text)):
            n += self.add(Fact("vuln", m.upper(), "", source, sample))
        for m in set(_TTP.findall(text)):
            n += self.add(Fact("note", m, "ATT&CK 技战术", source, sample))
        return n

    def note(self, key: str, value: str, source: str, evidence: str = ""):
        self.add(Fact("note", key, value, source, evidence))

    # ---- 读 ----
    def query(self, key: str) -> list[Fact]:
        with self._lock:
            return [self._facts[i] for i in self._by_key.get(key, [])]

    def by_kind(self, kind: str) -> list[Fact]:
        with self._lock:
            return [f for f in self._facts if f.kind == kind]

    def all_facts(self) -> list[Fact]:
        with self._lock:
            return list(self._facts)

    def entities_summary(self) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for f in self.all_facts():
            if f.kind in ("ip", "domain", "host", "account", "process", "hash"):
                if f.key not in out.setdefault(f.kind, []):
                    out[f.kind].append(f.key)
        return out

    def dump(self) -> str:
        return json.dumps([f.to_dict() for f in self.all_facts()], ensure_ascii=False, indent=2)

    def raw_corpus(self) -> str:
        """全部原始证据文本（最近 N 条工具输出），供 grounding 全文锚定。"""
        with self._lock:
            return "\n".join(self._raw)
