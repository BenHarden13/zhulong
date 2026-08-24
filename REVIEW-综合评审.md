# 烛龙项目综合评审：能否拿奖 + 与同类方案对比

> 评审时间：2026-08-24（距 9 月 5 日提交剩 ~12 天）
> 评审方法：逐文件代码审查 + 对照赛题三档评分标准 + 与参考项目（hxbai、trustguard-xdr-mock）横向对比

---

## 一、刚完成的硬编码消除（本轮修复）

### 问题回顾
用户要求："查看我方案里面所有硬编码的字段，不要使用硬编码"。

原方案中，XDR 告警字段列表在 **4 个文件**里各自硬编码，且互相不一致：
- `internal_api.py` `_TABLE_FIELDS`：只请求 13 个字段
- `internal_api.py` `to_agent_alert()`：只映射 9 个字段
- `tools.py` `_extract_proof()`：硬编码 ~50 个字段名做分类提取
- `demo_real_triage.py` `alert_proof()`：硬编码 ~50 个字段做透传

**根因**：没有单一数据源（single source of truth），每个消费端各自维护字段列表，导致字段遗漏、不一致、维护困难。

### 修复方案：统一字段注册表

创建 `zhulong/xdr/fields.py` 作为唯一字段定义源：

```
fields.py（单一数据源）
  ├── FieldDef 数据类：name, category, label, is_evidence, max_len, flat, agent_key
  ├── _REGISTRY：70 个字段定义，11 个分类
  └── 公共 API：
       ├── all_query_fields()     → 供 internal_api 构造 tableFields
       ├── to_agent_alert(raw)    → 供 internal_api 行→告警映射
       ├── extract_evidence(raw)  → 供 tools.py 证据提取
       ├── pass_through(alert)     → 供 demo_real_triage.py 透传
       └── norm_cell(v, field_def) → UI 单元格结构规范化
```

**4 个消费端全部改为引用 fields.py，零硬编码字段名**：

| 文件 | 改前 | 改后 |
|---|---|---|
| `internal_api.py` | `_TABLE_FIELDS = [13个字段]` + `to_agent_alert()` 手写映射 | `F.all_query_fields()` + `F.to_agent_alert(raw)` |
| `tools.py` | `_extract_proof()` 80 行硬编码字段分类 | `F.extract_evidence(client.alert_proof(uuid))` |
| `demo_real_triage.py` | `alert_proof()` 80 行硬编码透传 | `F.pass_through(a)` |
| `gateway.py` | `_order()` auto 模式无 mock 兜底 | 末尾追加 `"mock"` |

### 验证结果
- 8 项单测全部通过 ✅
- mock LLM 全链路跑通：3 条告警 → SuperAgent → 结论 + 处置动作 ✅
- 字段注册表：70 查询字段 / 9 证据字段 / 70 Agent 字段 ✅
- 证据提取验证：含 HTTP 证据、GPT 研判、ATT&CK、处置建议 ✅

---

## 二、赛题评分对照（100 分制）

### 基础任务（70 分）—— 场景化安全智能体构建

> 赛题原文："基于深信服 AI 安全平台内置的垂域大模型和低代码编排引擎，开发解决单一特定安全痛点的智能体。如未完成，按照完成度给予评定，最多不超过 40 分。"

| 要求 | 当前状态 | 评分预估 |
|---|---|---|
| 基于 FastGPT 低代码引擎 | ❌ **只有 `agents/fastgpt/README.md` 设计文档，无平台侧编排产物** | 严重扣分 |
| 四大场景智能体（误报剔除/报告生成/漏洞排查/通报调查） | ❌ 无 FastGPT workflow 导出 JSON、无截图 | 0-15 分 |
| 创新性 | 🟡 MCP 工具网关设计有新意（Swagger→FastGPT 导入），但未在平台上验证 | 加分有限 |
| 系统可运行 | ✅ `python scripts/demo_triage.py` 零配置跑通 | 部分满足 |

**基础任务预估得分：15-25 / 70 分**

**这是最大风险点。** 赛题明确写"如未完成，按照完成度给予评定，最多不超过 40 分"。当前 FastGPT 智能体只有设计没有产物。MCP 工具网关（`mcp_server.py`）虽然设计精良（HTTP Swagger + MCP stdio 双模式），但如果没有在 FastGPT 平台上实际创建应用并截图/录屏，评委无法认定"完成"。

### 进阶任务（20 分）—— 领域知识增强与工具扩展

| 要求 | 当前状态 | 评分预估 |
|---|---|---|
| 安全垂直领域知识库 | ✅ 知识卡库 53 张种子卡（双语 2-gram 召回 + 反指纹） | 强 |
| RAG 抗幻觉 | ✅ 混合 RRF 检索，A/B 实测 hit@1=94.3% vs 纯 BM25 65.7% | 强 |
| ATT&CK 战术图谱 | ✅ STIX 建图，多跳查询（T1505.003→战术/缓解/检测数据源） | 中强 |
| 准确性与完整性 | ✅ 有量化评测（rag_eval.json） | 强 |
| 商用标准程度 | 🟡 知识卡有来源分级（verified/seed），但无持续更新机制 | 中 |

**进阶任务预估得分：15-18 / 20 分**

这是项目最强的部分。知识卡+RAG 有完整设计、实现和量化评测，且与三重校验门共享 token 体系（检索实体锚定 = 研判校验），架构一致性高。

### 挑战任务（10 分）—— 超级智能体

| 要求 | 当前状态 | 评分预估 |
|---|---|---|
| CoT 思维链 | ✅ 完整推理链落盘 JSONL + web/cot.html 可视化回放 | 强 |
| 跨域协同（流量→进程→账号） | 🟡 工具齐全（alert_proof/incident_entities/list_vulns/kb_query），但实测中 ReAct 循环倾向重复调用同一工具 | 中 |
| 自主规划 + ReAct | ✅ ReAct 状态机 + 三段式接力 relay | 强 |
| 调用各类安全工具 | 🟡 block_ip 实现了，isolate_host 是 NotImplementedError | 中 |
| 零人工干预闭环 | ✅ 分级授权 L0-L3 + 置信度跳闸 + 回滚句柄 | 强 |
| 准确性 | 🔴 cot.jsonl 显示真实平台 5 条告警 0% 通过三重校验（证据不足）——刚修复但未重新验证 | 弱→待验证 |

**挑战任务预估得分：5-7 / 10 分**

三重校验门是核心创新且设计完善，但"在真实数据上 0% 通过"的历史记录是硬伤。刚完成的 fields.py 修复应该解决了证据不足问题，但需要在真实平台上重新跑一次验证。

### 综合初审预估：35-50 / 100 分

| 档位 | 分数区间 | 当前状态 |
|---|---|---|
| 特等奖 | 90+ | ❌ 差距很大 |
| 一等奖 | 80-89 | ❌ 差距较大 |
| 二等奖 | 70-79 | ⚠️ 需补齐 FastGPT + 文档 |
| 三等奖 | 60-69 | ⚠️ 可争取，需完成基础任务最低要求 |
| 落选 | <60 | 🔴 当前状态有落选风险 |

---

## 三、与参考项目对比分析

### 3.1 与 hxbai（Tsecbench v1 排名第一，93.4 分）对比

hxbai 是同一架构谱系的 CTF 解题 Agent，在腾讯安全 Tsecbench 上实测 70/74 flag（94.6%），排名第一。

| 维度 | hxbai（已验证） | 烛龙（当前） | 差距分析 |
|---|---|---|---|
| **架构核心** | Blackboard + Verify三重门 + StopLoss + Relay + Knowledge Cards | 完全相同 | ✅ 架构同源，设计成熟 |
| **验证结果** | 94.6% flag 准确率，实测 #1 | 真实数据 0% 通过（刚修复） | 🔴 缺实测验证 |
| **StopLoss** | session cap + dry_streak + unreachable_streak + multi_flag ceiling + lifetime cap | time budget + dry_streak + 单工具重复检测 | hxbai 更成熟（多场景调度） |
| **Scheduler** | run_fleet 并发调度 + best_of 重试 + difficulty-aware | 单线程顺序处理 | 🔴 烛龙缺并发能力 |
| **知识卡** | 53 张，2-gram 混合召回 + 反指纹 + 来源三级 | 53 张种子卡，完全同构 | ✅ 持平 |
| **工具链** | 9 组内置工具（web/pentest/cloud/evasion） | 6 个 XDR 工具（alert_proof/incident_entities/list_vulns/kb_query/block_ip/whitelist） | 各有侧重 |
| **领域适配** | CTF 靶场（flag 提交） | 安全运营（告警研判+处置） | 烛龙更贴合赛题 |
| **可观测性** | obs.emit 事件系统 | CoT JSONL + cot.html | 持平，烛龙可视化更好 |

**关键洞察**：烛龙与 hxbai 共享同一架构 DNA（Blackboard/Verify/StopLoss/Relay/Knowledge），这套架构已在 Tsecbench 上证明了 93.4 分的实力。但 hxbai 的成功来自**实测验证**——它的每个组件都有跑测数据支撑。烛龙目前缺少这个"已验证"标签。

**应借鉴的 hxbai 模式**：
1. **run_fleet 并发调度**：烛龙的 SuperAgent 一次只处理一条告警，hxbai 能并发处理多条——安全运营场景下并发处理多条告警是刚需
2. **best_of 重试**：对低置信度告警可以多次推理取最优结果
3. **verify 置信分级跳闸**：hxbai 的 verify 有"高置信候选直接提交"的跳闸机制，烛龙可以借鉴到"高置信告警直接处置"
4. **可观测事件系统**：hxbai 的 obs.emit 比 JSONL 更结构化

### 3.2 与 trustguard-xdr-mock（杭电-深信服联合）对比

trustguard-xdr-mock 是杭电-深信服联合团队开发的 XDR Mock 系统。

| 维度 | trustguard-xdr-mock | 烛龙 | 差距分析 |
|---|---|---|---|
| **XDR 接口覆盖** | 6 类完整（告警/事件/日志/资产/白名单/响应任务）+ pydantic 严格校验 | 3 类（告警/事件/白名单）+ 手工映射 | 🔴 烛龙覆盖面窄 |
| **数据规范** | 依赖 trustguard-docs 官方规范，67 条真实样例全通过 | 从浏览器抓包逆向，无官方规范对齐 | 🟡 烛龙缺规范对齐 |
| **状态化** | SQLite 状态库，可查询可更新 | 无状态化（demo_client 静态数据） | 🔴 烛龙缺状态化 |
| **可重复评测** | 场景播种 + ground truth 隔离保存 | 无场景播种机制 | 🔴 烛龙缺可重复评测 |
| **AK/SK 签名** | 完整签名验证（canonical/auth_code/signer/verifier） | 有签名代码但未实测 | 🟡 |
| **Docker** | 多阶段构建 + 数据卷挂载 | 无 Docker | 🟡 |

**关键洞察**：trustguard-xdr-mock 解决的是"如何在没有真实 XDR 时做可重复评测"的问题。烛龙有真实平台访问权限，所以不需要 Mock——但烛龙缺少 trustguard 的**状态化和可重复评测**能力，这直接影响进阶任务的"商用标准程度"评分。

**应借鉴的 trustguard 模式**：
1. **pydantic 字段级校验**：烛龙的 fields.py 可以加 pydantic 模型做字段级校验，提升数据质量
2. **场景播种 + ground truth**：eval/ 模块应该能播种已知告警 + 隔离保存期望结果，实现可重复 pass^k 评测
3. **Docker 部署**：至少提供 Dockerfile，让评委能一键部署

---

## 四、距拿奖的差距与优先级

### 拿奖最低门槛（三等奖 60 分）

| 必须完成 | 工作量 | 当前 |
|---|---|---|
| FastGPT 至少 2 个智能体在平台上创建并截图 | 2-3 天 | ❌ |
| 四份文档从骨架变成提交稿 | 2 天 | ❌ |
| 修复后的系统在真实平台上重跑验证 | 0.5 天 | ✅ 代码已修复，待验证 |
| PPT + 3 分钟视频 | 1 天 | ❌ |

### 冲击二等奖（70 分）的额外要求

| 额外完成 | 工作量 | 当前 |
|---|---|---|
| FastGPT 四智能体全部落地 | +1 天 | ❌ |
| EDR 隔离至少 dry-run 实现 | 0.5 天 | ❌ |
| NTA 回放评测出真实数字 | 1 天 | ❌ |
| 数字一致性修复（总结报告 vs README vs logs） | 0.5 天 | ❌ |
| 对抗赛基础准备（注入测试用例） | 1 天 | ❌ |

### 冲击一等奖（80 分）的额外要求

| 额外完成 | 工作量 | 当前 |
|---|---|---|
| 并发调度（借鉴 hxbai run_fleet） | 1 天 | ❌ |
| pass^k 可靠性评测真实出数 | 1 天 | ❌ |
| Docker 部署 + 评委可复现 | 0.5 天 | ❌ |
| 抗提示注入实测 | 1 天 | ❌ |

---

## 五、核心优势（评审时可打的牌）

1. **三重校验门**——全开源生态未见同类工程化实现。hxbai 在 CTF 场景验证了这套 verify 体系（94.6%），烛龙把它迁移到安全运营场景，理论上有同等的抗幻觉能力。前提是**必须在真实平台上跑出通过案例**。

2. **证据链 CoT 时间线**——web/cot.html 单文件可视化回放，每个结论可回溯到告警 ID/日志字段/情报命中。这在安全运营场景下有独特价值（审计合规）。

3. **分级动作授权**——L0-L3 按影响面×可逆性分级，置信度跳闸触发，回滚句柄自动附带。赛题要求"零人工干预"，这个设计是"零人工干预的正确打开方式"。

4. **知识卡+RAG 量化评测**——混合 RRF hit@1=94.3% 有真实 A/B 对比数据，ATT&CK STIX 零抽取误差建图。

5. **统一字段注册表**（本轮新增）——70 个字段单一数据源，11 个分类，4 个消费端零硬编码。架构整洁度提升。

6. **双层架构**——平台智能体层（FastGPT）+ SuperAgent 层（自研），覆盖赛题三档。虽然 FastGPT 侧未落地，但架构设计完整。

---

## 六、结论

### 能否拿奖？

**当前状态：有落选风险（35-50 分）。** 核心创新设计过硬，但 FastGPT 基础任务（70 分）只有设计没有产物，文档是骨架，缺少 PPT/视频。

**完成最低门槛后：可冲三等奖（60-69 分）。** 修复后的代码质量足够，关键是补齐 FastGPT 产物 + 文档 + 视频。

**全力以赴后：有机会冲二等奖（70-79 分）。** 需要在 12 天内完成 FastGPT 四智能体落地 + NTA 评测 + 对抗赛准备。

### 最紧迫的 3 件事（按优先级）

1. **FastGPT 平台上创建至少 2 个智能体并截图/录屏**（堵住 70 分基础任务"未完成"风险）
2. **真实平台重跑 demo_real_triage.py 验证修复后的证据链**（证明三重校验门在真实数据上能通过）
3. **四份文档从骨架变成提交稿**（赛题硬性要求）

### 与 hxbai 对比的一句话总结

> 烛龙和 hxbai 共享同一套经过实战验证的架构 DNA（Blackboard/Verify/StopLoss/Relay/Knowledge），hxbai 在 Tsecbench 上以 93.4 分证明了这套架构的有效性。烛龙把它迁移到安全运营场景，方向正确、设计完善，但缺少 hxbai 那个"已验证"的实测数据——**补齐实测验证，是烛龙从"设计优秀"变成"实力证明"的关键一步。**
