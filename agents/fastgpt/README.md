# 基础任务（70分）：FastGPT 场景化智能体 × 烛龙工具网关

赛题原文要求基础任务"基于深信服 AI 安全平台**内置的垂域大模型（运营GPT、检测GPT）和低代码编排引擎**"开发——
因此四个基础智能体全部建在 **平台 FastGPT 编排** 上；烛龙自研部分以"外部工具"身份接入（工具库→自定义工具→外部 HTTP API / 外部 MCP），
形成"平台编排 + 自研工具底座"的组合，这正是赛题"智能融合"理念的落地姿势。

## 一、接入方式（先把工具网关挂进 FastGPT）

```bash
# 在能访问 XDR 平台的机器上启动（支持 .env 配置联动码）
cd zhulong
python -m zhulong.mcp_server --http 0.0.0.0:8807
```

XDR → AI共创(FastGPT) → 工具库 → 自定义工具 → **外部 HTTP API 接口**：
- 导入地址填 `http://<本机IP>:8807/swagger.json`（OpenAPI Schema）
- 读工具（list_alerts/alert_proof/incident_entities/kb_query…）默认可用
- 写工具需网关侧 `ZL_ALLOW_WRITE=1` 才暴露（fail-closed）

> OpenClaw 侧同理：设置→MCP 工具管理→外接 MCP，填 `python -m zhulong.mcp_server --stdio`。

## 二、四个智能体（对齐赛题点名的场景）

### A1 告警误报剔除官（主打）
- **编排**（参照平台内置"漏洞降噪"81 模块工作流的结构，实测模板存于
  `D:\挑战杯物料\_pdf_text\recon_authcode.json` → app_vuln_denoise）：
  1. workflowStart：入参 时间窗/等级/资产组
  2. HTTP工具 `list_alerts` 拉告警 → loop 批量执行
  3. 每条：HTTP工具 `alert_proof` 取证 → HTTP工具 `kb_query`（知识卡：误报模式卡）→ chatNode（运营大模型）研判
  4. code 节点汇总降噪统计 → answerNode 输出报告
- **与内置"漏洞降噪"的差异**：内置只做漏洞 VPT 过滤；A1 面向全类型告警、每条结论带证据锚点（引用告警字段/知识卡ID），可追问降噪依据

### A2 安全运营报告生成官
- 复用内置"安全运营报告生成"骨架，增加：
  - 工具：`platform_score`（大屏评分）+ `list_vulns`（脆弱性态势）
  - code 节点计算 处置率/降噪率/MTTR 占比 → 输出带数据来源标注的周报

### A3 漏洞排查与闭环官
- 编排：`list_vulns`（资产关联漏洞）→ kb_query（漏洞知识卡/修复预案）→ chatNode 生成修复优先级
→ HTTP工具 `mark_alert`/工单说明 → answerNode 输出闭环报告
- **差异**：从"查询"升级为"排查→建议→处置状态流转"闭环

### A4 安全通报调查官（演示爆款）
- 上传通报文件 → 文档提取（内置能力）提取 IP/域名 → loop 逐实体：`list_alerts` 关联历史 + `kb_query` 情报研判
→ 输出调查报告 + 处置建议（高置信条目直接给出 `block_ip` 调用参数，一键复制执行或由 SuperAgent 接管）

## 三、验收口径（写进测试文档的量化项）

| 智能体 | 指标 | 目标 |
|---|---|---|
| A1 | 降噪率（误报判定与人工金标一致比例） | ≥70%，给出混淆矩阵 |
| A2 | 报告数据来源可追溯率 | 100%（每个数字带接口来源） |
| A3 | 漏洞闭环完成率（建议→状态流转） | ≥90% |
| A4 | 实体关联查全率 | 展示命中率 |

评测数据源：NTA 数据集回放产生的真实告警 + `zhulong/eval/triage_eval.py`。
