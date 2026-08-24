# -*- coding: utf-8 -*-
"""ATT&CK STIX → 知识图谱：结构化多跳问答（进阶任务图谱层）。

与"切块向量化"的通用做法不同（评测文献证实向量在精确多跳上吃亏）：
STIX 本身就是结构化关系网，直接建图零抽取误差——
technique ↔ tactic（kill chain）↔ mitigation（mitigates）↔ detection strategy/data source。
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import field

_TID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.I)

# 常用中文术语 → 英文关键词（演示查询友好，可扩展）
_ZH_EN = {
    "webshell": "web shell", "网页壳": "web shell", "蚁剑": "antsword", "冰蝎": "behinder",
    "挖矿": "cryptomining", "勒索": "ransom", "钓鱼": "phishing", "横向移动": "lateral movement",
    "持久化": "persistence", "提权": "privilege escalation", "凭据": "credential",
    "命令执行": "command and scripting interpreter", "内鬼": "insider", "外传": "exfiltration",
    "数据窃取": "exfiltration", "暴力破解": "brute force", "发现": "discovery",
}


class AttckGraph:
    def __init__(self):
        self.tech: dict[str, dict] = {}          # stix_id → obj
        self.by_tid: dict[str, str] = {}         # T1055 → stix_id
        self.coa: dict[str, dict] = {}           # mitigation
        self.tactics: dict[str, dict] = {}
        self.det: dict[str, dict] = {}           # detection strategy / data source
        self.edges: list[tuple[str, str, str]] = []   # (src_stix, rel, dst_stix)

    # ---- 装载 ----
    @classmethod
    def load(cls, path: str) -> "AttckGraph":
        g = cls()
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        for o in data["objects"]:
            t, sid = o.get("type"), o.get("id", "")
            if o.get("revoked") or o.get("x_mitre_deprecated"):
                continue
            if t == "attack-pattern":
                g.tech[sid] = o
                for ext in o.get("external_references", []):
                    if ext.get("external_id", "").upper().startswith("T"):
                        g.by_tid[ext["external_id"].upper()] = sid
            elif t == "course-of-action":
                g.coa[sid] = o
            elif t == "x-mitre-tactic":
                g.tactics[sid] = o
            elif t in ("x-mitre-detection-strategy", "x-mitre-data-source", "x-mitre-data-component"):
                g.det[sid] = o
        for r in data["objects"]:
            if r.get("type") == "relationship":
                src, rel = r.get("source_ref", ""), r.get("relationship_type", "")
                dst = r.get("target_ref", "")
                if src in g.tech or src in g.coa or src in g.det:
                    g.edges.append((src, rel, dst))
        return g

    # ---- 查询 ----
    def find(self, q: str) -> dict | None:
        """T-ID / 英文名 / 中文术语 → technique 对象。"""
        q = q.strip()
        m = _TID.search(q.upper())
        if m and m.group(0) in self.by_tid:
            return self.tech[self.by_tid[m.group(0)]]
        low = q.lower()
        for zh, en in _ZH_EN.items():
            if zh in low:
                low = low.replace(zh, en)
        best, score = None, 0
        for sid, o in self.tech.items():
            name = o.get("name", "").lower()
            s = 0
            if low and low in name:
                s = 100
            elif name and name in low:
                s = 80
            else:
                toks = [w for w in re.findall(r"[a-z]{4,}", low)]
                s = sum(1 for w in toks if w in name) * 10
            if s > score:
                best, score = o, s
        return best if score >= 20 else None

    def hops(self, q: str) -> dict:
        """多跳：technique → 战术 / 缓解措施 / 检测策略与数据源 / 子技术 / 父技术。"""
        o = self.find(q)
        if not o:
            return {"found": False, "query": q}
        sid = o["id"]
        out = {"found": True, "query": q,
               "technique": self._brief(o),
               "tactics": [], "mitigations": [], "detections": [], "parent": None, "subtechniques": []}
        for phase in o.get("kill_chain_phases", []):
            out["tactics"].append(phase.get("phase_name", ""))
        for s, rel, d in self.edges:
            if d == sid and rel == "mitigates" and s in self.coa:
                out["mitigations"].append(self._name(self.coa[s]))
            elif s == sid and rel == "subtechnique-of" and d in self.tech:
                out["parent"] = self._brief(self.tech[d])
            elif d == sid and rel == "subtechnique-of" and s in self.tech:
                out["subtechniques"].append(self._brief(self.tech[s]))
            elif s == sid and rel in ("detects", "uses") and d in self.det:
                out["detections"].append(self._name(self.det[d]))
        # 去重
        for k in ("tactics", "mitigations", "detections"):
            out[k] = sorted(set(out[k]))[:6]
        return out

    def snippets(self, limit: int = 0) -> list[dict]:
        """生成混合检索索引文档（每技术一条，含 ID/名称/战术/缓解/描述）。"""
        docs = []
        for tid, sid in self.by_tid.items():
            o = self.tech[sid]
            h = self.hops(tid)
            text = (f"{tid} {o.get('name', '')} 战术:{','.join(h['tactics'])} "
                    f"缓解:{','.join(h['mitigations'])}。{o.get('description', '')[:400]}")
            docs.append({"id": tid, "text": text, "meta": {"kind": "attck", "source": "mitre stix",
                                                           "entities": [tid, o.get("name", "").lower()]}})
            if limit and len(docs) >= limit:
                break
        return docs

    @staticmethod
    def _brief(o: dict) -> dict:
        tid = next((e["external_id"] for e in o.get("external_references", [])
                    if e.get("external_id", "").upper().startswith("T")), "")
        return {"id": tid, "name": o.get("name", "")}

    @staticmethod
    def _name(o: dict) -> str:
        return o.get("name", "")


_default_path = os.path.join(os.path.dirname(__file__), "..", "..", "..",
                             "_reference", "attck", "enterprise-attack.json")
_cache: dict[str, AttckGraph] = {}


def get_graph(path: str | None = None) -> AttckGraph:
    """加载（带进程级缓存）。默认取 _reference/attck/enterprise-attack.json。"""
    p = os.path.abspath(path or _default_path)
    if p not in _cache:
        if not os.path.exists(p):
            raise FileNotFoundError(f"ATT&CK STIX 不存在：{p}（下载 mitre-attack/attack-stix-data）")
        _cache[p] = AttckGraph.load(p)
    return _cache[p]
