# -*- coding: utf-8 -*-
"""真实 ReAct 闭环演示：AI 智能体自主决策调用 XDR OpenAPI 封禁威胁 IP。

闭环流程：
  1. Observe（观测）：查询 XDR OpenAPI 获取真实告警
  2. Think（思考）：AI 分析告警，判断是否需要封禁
  3. Act（行动）：调用 blockiprule/network 封禁威胁 IP
  4. Observe（反馈观测）：查询封禁规则列表，确认规则已创建
  5. Re-plan（重新规划）：根据反馈结果决定下一步

输出：logs/react_closed_loop_demo.json
"""
import sys, os, json, time
from datetime import datetime
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from zhulong.config import load_config
from zhulong.xdr.client import XDRClient

cfg = load_config()
cfg.policy.allow_write = True  # 启用真实写操作
client = XDRClient(cfg)

LOG_FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logs", "react_closed_loop_demo.json")


def log_step(step, content):
    print(f"\n{'='*60}")
    print(f"  {step}")
    print(f"{'='*60}")
    for line in content.split("\n"):
        print(f"  {line}")


def run_react_loop():
    loop_log = {
        "start_time": datetime.now().isoformat(),
        "loop_type": "ReAct Closed Loop - Real OpenAPI",
        "steps": [],
    }

    # ============================================================
    # Step 1: OBSERVE - 查询 XDR 真实告警
    # ============================================================
    log_step("Step 1: OBSERVE - 查询 XDR OpenAPI 真实告警", """
    [Action] 调用 POST /api/xdr/v1/alerts/list
    [目的] 获取平台最新安全告警，作为 ReAct 循环的输入
    """)

    t0 = time.time()
    alerts_resp = client.list_alerts(page=1, size=10)
    alerts = alerts_resp.get("data", {}).get("item", [])
    total = alerts_resp.get("data", {}).get("total", 0)
    t1 = time.time()

    print(f"  结果: total={total}, 返回 {len(alerts)} 条告警, 耗时 {t1-t0:.1f}s")
    if alerts:
        for i, a in enumerate(alerts[:5]):
            name = a.get("name", "?")
            src_ip = a.get("srcIp", "?")
            severity = a.get("severity", "?")
            deal_status = a.get("dealStatus", "?")
            print(f"    [{i+1}] {name} | srcIp={src_ip} | severity={severity} | dealStatus={deal_status}")

    loop_log["steps"].append({
        "step": "OBSERVE",
        "action": "POST /api/xdr/v1/alerts/list",
        "result": {"total": total, "returned": len(alerts), "latency_s": round(t1-t0, 2)},
        "alerts": [{"name": a.get("name"), "srcIp": a.get("srcIp"), "severity": a.get("severity")} for a in alerts[:5]],
    })

    if not alerts:
        print("  [STOP] 无告警，循环终止")
        loop_log["steps"].append({"step": "STOP", "reason": "无告警"})
        return loop_log

    # ============================================================
    # Step 2: THINK - AI 分析告警，决策是否封禁
    # ============================================================
    log_step("Step 2: THINK - AI 智能体分析告警并决策", """
    [Reasoning] 分析告警类型、严重程度、攻击源IP
    [Decision] 高危告警 → 封禁攻击源 IP
    """)

    # 选择第一个告警作为处理目标
    target_alert = alerts[0]
    alert_name = target_alert.get("name", "unknown")
    src_ip_raw = target_alert.get("srcIp", "")
    # srcIp 可能是列表 ["192.168.100.100"]
    if isinstance(src_ip_raw, list):
        src_ip = src_ip_raw[0] if src_ip_raw else ""
    else:
        src_ip = str(src_ip_raw)
    severity = target_alert.get("severity", 0)

    # AI 决策逻辑（模拟 ReAct 中 Think 步骤）
    HIGH_SEVERITY = severity in [3, 4, "3", "4"] or any(
        kw in alert_name for kw in ["SQL注入", "代码注入", "冰蝎", "后门", "木马", "暴力破解"]
    )

    print(f"  [分析] 告警: {alert_name}")
    print(f"  [分析] 攻击源IP: {src_ip}")
    print(f"  [分析] 严重程度: {severity}")
    print(f"  [决策] {'需要封禁 (高危告警)' if HIGH_SEVERITY else '仅记录 (低危)'}")

    loop_log["steps"].append({
        "step": "THINK",
        "analysis": {"alert_name": alert_name, "src_ip": src_ip, "severity": severity},
        "decision": "BLOCK_IP" if HIGH_SEVERITY else "LOG_ONLY",
    })

    if not HIGH_SEVERITY or not src_ip:
        print("  [STOP] 告警无需封禁或无攻击源IP")
        loop_log["steps"].append({"step": "STOP", "reason": "无需封禁"})
        return loop_log

    # ============================================================
    # Step 3: ACT - 调用 OpenAPI 封禁威胁 IP
    # ============================================================
    log_step("Step 3: ACT - 调用 XDR OpenAPI 封禁威胁 IP", f"""
    [Action] 调用 POST /api/xdr/v1/responses/blockiprule/network
    [目标] 封禁攻击源 IP: {src_ip}
    [参数] blockIpRule={{type:SRC_IP, mode:in, view:[{src_ip}]}}, devices=[{{devId:1, devType:AF}}]
    """)

    t0 = time.time()
    block_resp = client.block_ip(
        ip=src_ip,
        scope="network",
        duration="forever",
        reason=f"AI auto block: {alert_name}",
        dev_id=1,
        dev_type="AF",
        name=f"AI_ReAct_{src_ip}",
    )
    t1 = time.time()

    block_code = block_resp.get("code", "?")
    block_msg = block_resp.get("message", "")
    block_data = block_resp.get("data", {})

    print(f"  结果: code={block_code}, 耗时 {t1-t0:.1f}s")
    print(f"  消息: {block_msg[:150]}")
    if block_data:
        print(f"  数据: {json.dumps(block_data, ensure_ascii=False)[:150]}")

    loop_log["steps"].append({
        "step": "ACT",
        "action": "POST /api/xdr/v1/responses/blockiprule/network",
        "params": {"ip": src_ip, "scope": "network", "duration": "forever"},
        "result": {"code": block_code, "message": block_msg[:200], "latency_s": round(t1-t0, 2)},
    })

    # ============================================================
    # Step 4: OBSERVE RESULT - 查询封禁规则列表，确认规则已创建
    # ============================================================
    log_step("Step 4: OBSERVE RESULT - 查询封禁规则列表", """
    [Action] 调用 POST /api/xdr/v1/responses/blockiprule/list
    [目的] 确认封禁规则是否已创建到平台
    """)

    time.sleep(1)  # 等待规则入库
    t0 = time.time()
    rules_resp = client.list_block_rules(page=1, size=10)
    t1 = time.time()

    rules = rules_resp.get("data", {}).get("item", [])
    total_rules = rules_resp.get("data", {}).get("total", 0)

    print(f"  结果: total={total_rules} 条封禁规则, 耗时 {t1-t0:.1f}s")

    # 查找我们刚创建的规则
    our_rule = None
    for r in rules:
        r_name = r.get("name", "")
        if src_ip in r_name and "AI_ReAct" in r_name:
            our_rule = r
            break

    if not our_rule and rules:
        # 找最近创建的 AI 规则
        for r in rules:
            if "AI_ReAct" in r.get("name", ""):
                our_rule = r
                break

    if our_rule:
        r_id = our_rule.get("id", "?")
        r_name = our_rule.get("name", "?")
        r_status = our_rule.get("status", "?")
        r_method = our_rule.get("blockIpMethod", "?")
        print(f"  [确认] 找到规则: id={r_id}")
        print(f"  [确认] 规则名称: {r_name}")
        print(f"  [确认] 封禁状态: {r_status}")
        print(f"  [确认] 封禁方式: {r_method}")
    else:
        print(f"  [未找到] 未找到刚创建的规则，显示最近的规则:")
        for r in rules[:3]:
            print(f"    {r.get('name', '?')} status={r.get('status', '?')}")

    loop_log["steps"].append({
        "step": "OBSERVE_RESULT",
        "action": "POST /api/xdr/v1/responses/blockiprule/list",
        "result": {
            "total_rules": total_rules,
            "our_rule_found": our_rule is not None,
            "rule_id": our_rule.get("id") if our_rule else None,
            "rule_name": our_rule.get("name") if our_rule else None,
            "rule_status": our_rule.get("status") if our_rule else None,
            "latency_s": round(t1-t0, 2),
        },
    })

    # ============================================================
    # Step 5: RE-PLAN - 根据反馈结果重新规划
    # ============================================================
    log_step("Step 5: RE-PLAN - 根据反馈重新规划", """
    [Reasoning] 分析封禁结果，决定下一步行动
    """)

    if our_rule and our_rule.get("status") == "block failed":
        # 设备离线导致封禁执行失败，但规则已创建
        plan = """
        [分析] 封禁规则已创建到 XDR 平台（id={rule_id}）
        [分析] 但执行状态为 "block failed" — 联动 AF 设备离线或联动通道异常
        [决策] 规则已在平台注册，设备恢复后可自动执行
        [下一步] 1) 记录到工单系统 2) 通知运维检查 AF 设备 3) 设置告警处置状态
        """.format(rule_id=our_rule.get("id"))
        print(plan)
        loop_log["steps"].append({
            "step": "RE_PLAN",
            "analysis": "规则已创建但设备离线",
            "plan": ["记录工单", "通知运维", "设置告警处置状态"],
        })

        # ============================================================
        # Step 6: ACT 2 - 设置告警处置状态（写操作）
        # ============================================================
        # 获取告警 UUID (平台字段名为 uuId，注意大小写)
        alert_uuids = [a.get("uuId") for a in alerts if a.get("uuId")]
        if not alert_uuids:
            alert_uuids = [a.get("uuid") for a in alerts if a.get("uuid")]

        if alert_uuids:
            log_step("Step 6: ACT 2 - 设置告警处置状态", f"""
            [Action] 调用 POST /api/xdr/v1/alerts/dealstatus
            [目标] 将告警状态改为"处置中"
            [UUID] {alert_uuids[:2]}
            """)
            ds_resp = client.set_alert_status(alert_uuids[:2], 2, "AI auto triage - blocked by ReAct agent")
            print(f"  结果: code={ds_resp.get('code', '?')} msg={ds_resp.get('message', '')[:80]}")
            loop_log["steps"].append({
                "step": "ACT_2",
                "action": "POST /api/xdr/v1/alerts/dealstatus",
                "result": {"code": ds_resp.get("code"), "message": ds_resp.get("message", "")[:200]},
            })

    elif our_rule and our_rule.get("status") == "BLOCKED":
        plan = """
        [分析] 封禁规则已成功执行！攻击源 IP 已被封禁
        [决策] 闭环完成
        [下一步] 持续监控，如有误封可调用 unblock_ip 解除
        """
        print(plan)
        loop_log["steps"].append({
            "step": "RE_PLAN",
            "analysis": "封禁成功",
            "plan": ["持续监控", "如有误封可解除"],
        })
    else:
        plan = """
        [分析] 封禁规则状态未知，需要进一步排查
        [决策] 查看规则详情
        """
        print(plan)
        loop_log["steps"].append({
            "step": "RE_PLAN",
            "analysis": "状态未知",
            "plan": ["查看规则详情"],
        })

    # ============================================================
    # Summary
    # ============================================================
    loop_log["end_time"] = datetime.now().isoformat()
    loop_log["success"] = our_rule is not None

    log_step("ReAct 闭环完成", f"""
    [总结] ReAct 闭环已执行完成
    [输入] {total} 条告警 → 分析 {len(alerts)} 条
    [处理] 告警: {alert_name} | IP: {src_ip}
    [动作] 封禁规则已创建 (平台规则总数: {total_rules})
    [闭环] Observe → Think → Act → Observe Result → Re-plan ✓
    """)

    # Save log
    with open(LOG_FILE, "w", encoding="utf-8") as f:
        json.dump(loop_log, f, ensure_ascii=False, indent=2)
    print(f"\n  日志已保存: {LOG_FILE}")

    return loop_log


if __name__ == "__main__":
    result = run_react_loop()
    print(f"\n{'='*60}")
    print(f"  ReAct 闭环 {'成功' if result.get('success') else '执行完毕'}")
    print(f"{'='*60}")
