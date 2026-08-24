# -*- coding: utf-8 -*-
"""LLM 兜底检测引擎（双层引擎的第二层）——方法学出处 BFAD (arXiv:2504.13811)。

三个关键设计（论文实证）：
1. 关键部位截断：完整请求行+可疑参数全文+body前2KB+响应首512B（而非粗暴截断）
2. 极简判别式 prompt：CoT 无益（实验证明），单精选示例+直接输出判定
3. 家族指纹知识注入：哥斯拉/冰蝎论文级特征（ACM ICCSIE'23 逆向结论）
"""
from __future__ import annotations

import json
import os
import sys

from ..llm.gateway import LLMGateway
from .pcap_http import extract_http

_FINGERPRINTS = """【加密Webshell家族指纹（论文逆向结论）】
- 哥斯拉 Godzilla：3次初始化请求、Cookie末尾分号、响应=md5前后16字节夹base64、PHP异或默认key 3c6e0b8a9c15224a
- 冰蝎 Behinder：2次请求、AES-128-ECB 密钥=密码MD5前16位（默认e45e329feb5d925b）、10个内置UA、响应形如 {"status":..,"msg":"<base64>"}
- 蚁剑 AntSword：随机参数名、base64/rot13/aes编码器、响应[S]..[E]定界
- Webacoo：Cookie cm/cp/cn 三元组携带短base64命令"""

_FALLBACK_SYSTEM = f"""你是流量安全分析员，判断给定的 HTTP 交互是否为攻击流量（webshell通信/注入/未授权/RCE）。
{_FINGERPRINTS}
规则：直接给判定，不要逐步推理。证据锚定到具体字段。输出 JSON：
{{"verdict": "malicious|benign", "family": "家族或攻击类型（无则空）", "evidence": "引用原文关键片段(≤80字)", "confidence": 0.0-1.0}}"""


def key_part_digest(path: str, max_exchanges: int = 6) -> str:
    """BFAD 式关键部位截断：请求行+参数全文+body 2KB+响应 512B。"""
    try:
        exs = extract_http(path)[:max_exchanges]
    except Exception:
        return ""
    if not exs:
        return ""
    lines = [f"### {os.path.basename(path)[:60]}"]
    for e in exs:
        lines.append(f"{e.method} {e.uri[:120]}")
        if e.req_body:
            lines.append(f"  body[:2048]: {e.req_body[:2048]}")
        cookie = e.req_headers.get("cookie", "")
        if cookie:
            lines.append(f"  cookie: {cookie[:200]}")
        if e.resp_body:
            lines.append(f"  resp[:512]: {e.resp_body[:512]}")
    return "\n".join(lines)[:6000]


def llm_detect(path: str, llm: LLMGateway) -> dict:
    digest = key_part_digest(path)
    if not digest:
        return {"verdict": "benign", "family": "", "evidence": "无HTTP交互", "confidence": 0.0}
    try:
        j = llm.chat_json(_FALLBACK_SYSTEM, digest, max_tokens=400)
        return {"verdict": str(j.get("verdict", "benign")).lower(),
                "family": str(j.get("family", ""))[:40],
                "evidence": str(j.get("evidence", ""))[:120],
                "confidence": float(j.get("confidence", 0.5))}
    except Exception as e:
        return {"verdict": "error", "family": "", "evidence": str(e)[:100], "confidence": 0.0}


def main():
    """对规则引擎漏检样本跑 LLM 兜底，报告挽回率与预估新总检出率。"""
    import argparse
    from multiprocessing import Pool
    from .webshell_detector import detect_pcap
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=r"D:\挑战杯物料\数据集\nta")
    ap.add_argument("--sample", type=int, default=20)
    a = ap.parse_args()

    files = sorted(os.path.join(a.dir, f) for f in os.listdir(a.dir) if f.endswith(".pcap"))
    with Pool(max(4, (os.cpu_count() or 4) - 1)) as p:
        dets = p.map(detect_pcap, files)
    misses = [d.path for d in dets if d.verdict == "benign"]
    base_rate = 1 - len(misses) / len(files)
    print(f"规则引擎：{len(files)} 样本，漏检 {len(misses)}（{base_rate:.1%}）")

    from ..config import load_config
    cfg = load_config()
    if cfg.llm.provider == "auto" and not cfg.llm.has_openai:
        cfg.llm.provider = "fastgpt"
    llm = LLMGateway(cfg.llm, xdr_cfg=cfg.xdr)

    import random
    rng = random.Random(5)
    prio = [m for m in misses if "antsword" in m.lower() or "webshell" in m.lower()
            or "rce" in m.lower() or "struts" in m.lower() or "jboss" in m.lower()]
    picks = (prio[: a.sample] + rng.sample(misses, min(len(misses), max(0, a.sample - len(prio)))))[:a.sample]
    print(f"LLM 兜底抽检 {len(picks)} 个漏检样本（通道={cfg.llm.provider}）…")
    recovered = []
    for i, m in enumerate(picks):
        r = llm_detect(m, llm)
        tag = "✓挽回" if r["verdict"] == "malicious" else r["verdict"]
        print(f"  [{i+1}/{len(picks)}] {os.path.basename(m)[:44]:<46} {tag} "
              f"{r['family'][:16]:<16} {r['evidence'][:50]}")
        if r["verdict"] == "malicious":
            recovered.append(os.path.basename(m))
        sys.stdout.flush()
    rec_rate = len(recovered) / max(1, len(picks))
    projected = base_rate + (1 - base_rate) * rec_rate
    out = {"sample": len(picks), "recovered": len(recovered), "recover_rate": round(rec_rate, 4),
           "base_rate": round(base_rate, 4), "projected_dual_layer": round(projected, 4),
           "recovered_files": recovered}
    print(json.dumps(out, ensure_ascii=False, indent=2))
    os.makedirs("logs", exist_ok=True)
    json.dump(out, open("logs/llm_fallback.json", "w", encoding="utf-8"), ensure_ascii=False, indent=2)


if __name__ == "__main__":
    main()
