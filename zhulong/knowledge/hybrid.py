# -*- coding: utf-8 -*-
"""混合检索引擎：BM25 + 哈希向量 + RRF 融合 + 实体加权 + 词面重排。

"基于我们数据模型特色"的三点创新：
1. 平台不开放 embedding 端点（实测 404）→ 自建零依赖向量层（中英混编字符 n-gram 哈希）
2. 实体锚定与研判校验共用一套 token 体系（IP/CVE/TID/引号词）——检索命中即可被 verify 锚定
3. 图谱文档（ATT&CK STIX 结构化展开）与知识卡同池混检，一次查询三路召回
"""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field

_ZH = re.compile(r"[\u4e00-\u9fff]")
_WORD = re.compile(r"[a-zA-Z][a-zA-Z0-9_-]{1,}")
_ENTITY = re.compile(r"\b(?:T\d{4}(?:\.\d{3})?|CVE-\d{4}-\d{4,7}|(?:\d{1,3}\.){3}\d{1,3})\b", re.I)


def tokenize(text: str) -> list[str]:
    """中英混合分词：英文词 + 中文单字bigram（保持与 cards.tokenize 兼容的召回粒度）。"""
    toks = _WORD.findall(text.lower())
    zh = _ZH.findall(text)
    toks += ["".join(bg) for bg in zip(zh, zh[1:])]
    toks += zh  # 单字兜底（短查询）
    return toks


def entities_of(text: str) -> set[str]:
    return {e.lower() for e in _ENTITY.findall(text)}


def _hash_vec(tokens: list[str], dim: int = 256) -> list[float]:
    v = [0.0] * dim
    for t in tokens:
        h = hash(t) % dim
        sign = 1.0 if (hash(t + "#") & 1) else -1.0
        v[h] += sign
    n = math.sqrt(sum(x * x for x in v)) or 1.0
    return [x / n for x in v]


def _cos(a: list[float], b: list[float]) -> float:
    return sum(x * y for x, y in zip(a, b))


@dataclass
class Doc:
    id: str
    text: str
    meta: dict = field(default_factory=dict)

    def entities(self) -> set[str]:
        return entities_of(self.text) | {e.lower() for e in self.meta.get("entities", [])}


class HybridIndex:
    def __init__(self, docs: list[dict]):
        self.docs: list[Doc] = [d if isinstance(d, Doc) else Doc(**d) for d in docs]
        self._tf: list[Counter] = []
        self._len: list[int] = []
        self._vec: list[list[float]] = []
        self._df: Counter = Counter()
        for d in self.docs:
            ts = tokenize(d.text)
            c = Counter(ts)
            self._tf.append(c)
            self._len.append(max(1, len(ts)))
            self._vec.append(_hash_vec(ts))
            for t in c:
                self._df[t] += 1
        self._n = len(self.docs)
        self._avgdl = sum(self._len) / self._n if self._n else 1

    # ---- BM25 ----
    def bm25(self, query: str, k1: float = 1.5, b: float = 0.75) -> list[tuple[str, float]]:
        qs = [t for t in tokenize(query) if len(t) > 1 or _ZH.match(t)]
        scores: list[tuple[str, float]] = []
        for i, tf in enumerate(self._tf):
            s = 0.0
            dl = self._len[i]
            for q in qs:
                f = tf.get(q, 0)
                if not f:
                    continue
                idf = math.log(1 + (self._n - self._df[q] + 0.5) / (self._df[q] + 0.5))
                s += idf * f * (k1 + 1) / (f + k1 * (1 - b + b * dl / self._avgdl))
            if s > 0:
                scores.append((self.docs[i].id, s))
        return sorted(scores, key=lambda x: -x[1])

    # ---- 向量 ----
    def vector(self, query: str) -> list[tuple[str, float]]:
        qv = _hash_vec(tokenize(query))
        out = [(d.id, _cos(qv, v)) for d, v in zip(self.docs, self._vec) if _cos(qv, v) > 0.05]
        return sorted(out, key=lambda x: -x[1])

    # ---- 词面重排（无 cross-encoder 的启发式二级精排）----
    def lexical_rerank(self, query: str, cand: list[str], topk: int = 5) -> list[tuple[str, float]]:
        qs = set(t for t in tokenize(query) if len(t) > 1)
        out = []
        for cid in cand:
            d = self._by_id(cid)
            if not d:
                continue
            ds = set(tokenize(d.text))
            overlap = len(qs & ds) / max(1, len(qs))
            ent_boost = 3.0 if (entities_of(query) & d.entities()) else 1.0
            out.append((cid, overlap * ent_boost))
        return sorted(out, key=lambda x: -x[1])[:topk]

    # ---- 主入口：RRF 融合 + 实体加权 + 重排 ----
    def search(self, query: str, topk: int = 5, use_vector: bool = True,
               use_bm25: bool = True, rrf_k: int = 60) -> list[dict]:
        runs = []
        if use_bm25:
            runs.append([i for i, _ in self.bm25(query)[:50]])
        if use_vector:
            runs.append([i for i, _ in self.vector(query)[:50]])
        if not runs:
            return []
        rrf: Counter = Counter()
        for run in runs:
            for rank, cid in enumerate(run):
                rrf[cid] += 1.0 / (rrf_k + rank + 1)
        qe = entities_of(query)
        fused = []
        for cid, s in rrf.items():
            d = self._by_id(cid)
            if qe and (qe & d.entities()):
                s *= 3.0
            fused.append((cid, s))
        fused.sort(key=lambda x: -x[1])
        top_ids = [c for c, _ in fused[:topk * 3]]
        reranked = self.lexical_rerank(query, top_ids, topk=topk)
        seen = {c for c, _ in reranked}
        for cid, _ in fused:                    # 重排不足 topk 时回填
            if len(reranked) >= topk:
                break
            if cid not in seen:
                reranked.append((cid, fused[[c for c, _ in fused].index(cid)][1]))
                seen.add(cid)
        return [self._doc_dict(cid, sc) for cid, sc in reranked]

    def _by_id(self, cid: str) -> Doc | None:
        for d in self.docs:
            if d.id == cid:
                return d
        return None

    def _doc_dict(self, cid: str, score) -> dict:
        d = self._by_id(cid)
        return {"id": cid, "score": round(float(score), 4),
                "text": d.text[:600], "meta": d.meta}


def build_default_index(include_attck: bool = True, cards=None) -> HybridIndex:
    """默认索引：知识卡 + ATT&CK 图谱展开 + 内置文档。"""
    docs: list[dict] = []
    if cards is not None:
        for c in cards.cards:
            docs.append({"id": f"card:{c.id}", "text": f"{c.title} {c.body}",
                         "meta": {"kind": "card", "source": c.source, "entities": c.fingerprints}})
    if include_attck:
        try:
            from .graph_attck import get_graph
            docs.extend(get_graph().snippets())
        except FileNotFoundError:
            pass
    return HybridIndex(docs)
