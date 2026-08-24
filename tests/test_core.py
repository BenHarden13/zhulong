# -*- coding: utf-8 -*-
"""烛龙核心模块单测：黑板/校验门/授权/止损/知识卡。运行：python -m pytest tests/ -q
无 LLM/无平台环境下全部可跑（质疑门在 LLM 缺席时走保守放行分支）。"""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zhulong.core.actions import ActionAuthority, Risk
from zhulong.core.blackboard import Blackboard, Fact
from zhulong.core.stoploss import StopLoss
from zhulong.core.verify import VerdictVerifier, extract_claim_tokens
from zhulong.knowledge.cards import CardStore, Card
from zhulong.xdr.demo_client import DemoXDRClient


class _NoLLM:  # LLM 缺席桩：质疑门应保守放行并标注
    def chat_json(self, *a, **k):
        raise RuntimeError("no llm")


def test_blackboard_extract_and_dedup():
    bb = Blackboard()
    raw = json.dumps({"src": "203.0.113.66", "dst": "10.10.3.21", "cve": "CVE-2025-21882",
                      "md5": "e3b0c44298fc1c149afbf4c8996fb924", "ttp": "T1505.003"})
    n1 = bb.add_raw(raw, "ut")
    n2 = bb.add_raw(raw, "ut")
    assert n1 >= 5 and n2 == 0, "重复输入应全部去重"
    assert bb.query("203.0.113.66")[0].attrs["zone"] == "external"
    assert bb.query("10.10.3.21")[0].attrs["zone"] == "internal"
    assert {f.key for f in bb.by_kind("vuln")} == {"CVE-2025-21882"}


def test_verify_grounding_rejects_hallucination():
    bb = Blackboard()
    bb.add(Fact("ip", "203.0.113.66", "外网地址", "alert", "src=203.0.113.66 攻击源"))
    v = VerdictVerifier(_NoLLM(), bb).verify(
        "true_positive",
        claims=["攻击源IP 1.2.3.4 对 10.10.3.21 发起利用"], base_confidence=0.9)
    assert not v.gates["grounding"] and v.confidence == 0.0, "编造 IP 必须被证据锚定门拒绝"


def test_verify_accepts_grounded_claims():
    bb = Blackboard()
    bb.add(Fact("ip", "203.0.113.66", "外网攻击源", "alert_proof", "src=203.0.113.66 uid=33 回显"))
    bb.add(Fact("process", "apache2", "webshell 宿主进程", "alert_proof", "process apache2 parent=systemd"))
    v = VerdictVerifier(_NoLLM(), bb).verify(
        "true_positive",
        claims=["203.0.113.66 为攻击源", "受害主机进程「apache2」存在命令执行回显"],
        base_confidence=0.9)
    assert v.gates["grounding"] and v.passed and v.confidence >= 0.85


def test_verify_false_positive_needs_benign_claim():
    bb = Blackboard()
    bb.add(Fact("ip", "198.51.100.9", "扫描源", "alert", "syn probe only"))
    v = VerdictVerifier(_NoLLM(), bb).verify(
        "false_positive", claims=["198.51.100.9 端口扫描"], base_confidence=0.8)
    assert not v.gates["review"], "判误报无 benign 解释应被复核门拦截"


def test_action_authority_grading():
    au = ActionAuthority(DemoXDRClient())
    low = au.authorize("block_ip", 0.5, ip="203.0.113.66")
    high = au.authorize("block_ip", 0.9, ip="203.0.113.66")
    assert low.decision in ("need_confirm", "rejected")
    assert high.decision == "dry_run", "demo 客户端写操作为 dry_run"
    iso = au.authorize("isolate_host", 0.7)
    assert iso.decision == "rejected", "L3 隔离低置信必须拒绝"


def test_stoploss_stale_and_budget():
    sl = StopLoss(max_steps=3, max_stale=2)
    assert not sl.observe("t", 5)[0]
    assert not sl.observe("t", 0)[0]
    hit, why = sl.observe("t", 0)
    assert hit and "无新增事实" in why


def test_cards_bilingual_and_antifingerprint():
    store = CardStore()
    store.add(Card("t1", "加密Webshell通信（蚁剑）", "attack_pattern",
                   fingerprints=["蚁剑", "webshell", "antsword"], anti_fingerprints=["健康检查"],
                   body="T1505.003 antsword encrypted webshell 研判"))
    assert store.recall("检测到蚁剑 PHP base64 加密流量"), "中文查询必须命中"
    assert store.recall("antsword encrypted traffic"), "英文查询必须命中"
    assert not store.recall("健康检查探活流量"), "反指纹必须一票拒卡"


def test_extract_claim_tokens():
    toks = extract_claim_tokens("源IP 203.0.113.66 利用 CVE-2025-21882 入侵「apache2」进程")
    assert "203.0.113.66" in toks and "CVE-2025-21882".upper() in [t.upper() for t in toks]
    assert "apache2" in toks
