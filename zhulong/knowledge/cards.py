# -*- coding: utf-8 -*-
"""安全知识卡库：误报模式 / 攻击研判 / ATT&CK 映射 / 处置预案的结构化卡片。

检索设计（吸收 hxbai knowledge/store 范式）：
- 中英混合召回：中文相邻两字滑窗 2-gram、英文整词，中文查询永不落空
- 指纹命中加权：卡片的 fingerprints 命中一条权重 ×3
- 反指纹（anti_fingerprint）负向拒卡：命中即一票否决——"像X但出现Y就不是这张卡"，
  防止错误卡片把整个研判会话带偏
- 来源分级：verified（本场确认回写）/ seed（人工精编）；writeback() 支撑"误报经验沉淀"
用途：① SuperAgent 研判上下文注入 ② 进阶任务知识库的"结构化一层"（与向量库互补）
"""
from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field, asdict

_EN_WORD = re.compile(r"[a-zA-Z][a-zA-Z0-9_-]{1,}")


def tokenize(text: str) -> set[str]:
    """中文 2-gram + 英文词。"""
    toks: set[str] = set(_EN_WORD.findall(text.lower()))
    zh = re.sub(r"[^\u4e00-\u9fff]", "", text)
    for i in range(len(zh) - 1):
        toks.add(zh[i:i + 2])
    return toks


@dataclass
class Card:
    id: str
    title: str
    kind: str                                  # false_positive | attack_pattern | attck_map | playbook
    fingerprints: list[str] = field(default_factory=list)      # 强指纹（命中×3）
    anti_fingerprints: list[str] = field(default_factory=list) # 反指纹（命中拒卡）
    body: str = ""                             # 研判/处置要点（markdown）
    source: str = "seed"                       # seed | verified | writeup
    provenance: str = ""                       # 出处
    created: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return asdict(self)


class CardStore:
    def __init__(self, dirs: list[str] | None = None):
        self.cards: list[Card] = []
        self._index: list[tuple[Card, set[str], set[str], set[str]]] = []
        for d in dirs or []:
            self.load_dir(d)

    def load_dir(self, d: str):
        if not os.path.isdir(d):
            return
        for fn in sorted(os.listdir(d)):
            if fn.endswith(".json"):
                try:
                    with open(os.path.join(d, fn), encoding="utf-8") as f:
                        raw = json.load(f)
                    self.add(Card(**{k: raw.get(k, Card.__dataclass_fields__[k].default)
                                    if hasattr(Card.__dataclass_fields__[k], "default") else raw.get(k)
                                    for k in ("id", "title", "kind", "fingerprints",
                                              "anti_fingerprints", "body", "source", "provenance")}))
                except Exception:
                    continue

    def add(self, card: Card):
        self.cards.append(card)
        blob = tokenize(card.title + " " + card.body)
        fp: set[str] = set()
        for w in card.fingerprints:
            fp |= tokenize(w.lower())
        afp: set[str] = set()
        for w in card.anti_fingerprints:
            afp |= tokenize(w.lower())
        self._index.append((card, blob, fp, afp))

    # ---- 召回 ----
    def recall(self, query: str, topk: int = 3, min_score: int = 2) -> list[dict]:
        q = tokenize(query)
        ql = {t.lower() for t in q}
        scored: list[tuple[int, Card]] = []
        for card, blob, fp, afp in self._index:
            if afp & ql:                      # 反指纹一票拒卡
                continue
            fp_hit = len(fp & ql)
            score = fp_hit * 3 + len((blob & q) - fp)
            if score >= min_score:
                scored.append((score, card))
        scored.sort(key=lambda x: -x[0])
        return [dict(card.to_dict(), score=s) for s, card in scored[:topk]]

    # ---- 经验沉淀（负知识与误报模式回写）----
    def writeback(self, title: str, kind: str, body: str, fingerprints: list[str] | None = None,
                  anti: list[str] | None = None, provenance: str = "") -> Card:
        card = Card(id=f"wb-{int(time.time())}", title=title, kind=kind,
                    fingerprints=fingerprints or [], anti_fingerprints=anti or [],
                    body=body, source="verified", provenance=provenance)
        self.add(card)
        return card

    def dump_dir(self, d: str):
        os.makedirs(d, exist_ok=True)
        for c in self.cards:
            with open(os.path.join(d, f"{c.id}.json"), "w", encoding="utf-8") as f:
                json.dump(c.to_dict(), f, ensure_ascii=False, indent=2)
