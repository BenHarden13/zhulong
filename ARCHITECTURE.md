# ARCHITECTURE.md — 烛龙项目架构全解

> **这个文件是给 AI 读的**。队友拿到代码后，让 AI 先读这个文件，就能理解整个项目的思路、结构、状态。
>
> 最后更新：2026-08-24

---

## 一、这个项目在干什么（30秒版）

参加挑战杯赛题 XH-202614（深信服发榜），用深信服 AI 安全平台构建安全告警研判智能体。

**核心做了一件事**：把 XDR 平台的告警洪流，变成有证据链、可信任、可自动处置的研判结论。

具体来说分三层：

```
告警输入 → Python 三重门验证引擎（确定性校验） → FastGPT 深度工作流（LLM研判）→ 结构化报告
                ↑                                      ↑
          规则匹配 + ATT&CK图谱                    三阶段LLM流水线
          语义分析 + 行为预言机                    意图识别→研判分析→报告生成
          Payload验证 + 回显检测
```

---

## 二、当前实际完成状态（非常重要）

### ✅ 已完成且实测通过

| 模块 | 状态 | 实测数据 |
|------|------|---------|
| FastGPT 深度工作流智能体 | ✅ 已发布 | 10条真实告警 100%准确，6维质量全6/6满分 |
| Python 三重门验证引擎 | ✅ 已完成 | 10条真实告警 100% True Positive，90% 三重门通过 |
| RAG 混合检索 | ✅ 已完成 | 70条测试集 Hit@1=94.3%, MRR=0.950 |
| 流量检测引擎（8引擎） | ✅ 已完成 | 2337条pcap，注入类检出率90.2%，整体81.2% |
| 知识库（ATT&CK图谱+种子卡） | ✅ 已完成 | 4张种子卡+STIX图谱 |
| MCP工具网关 | ✅ 已完成 | 11个工具，HTTP+MCP双模式 |
| CoT时间线可视化 | ✅ 已完成 | web/cot.html 单文件回放 |
| 8项核心单测 | ✅ 已通过 | pytest -q 全绿 |

### ⚠️ 部分完成

| 模块 | 现状 | 缺什么 |
|------|------|--------|
| ReAct 闭环 | Python有controller/relay框架 | 没实现"观测→反馈→重新规划"完整循环 |
| 跨域数据融合 | 用了XDR告警数据（含request/response） | 没接入EDR端点进程数据 |
| 自动处置闭环 | 有ActionAuthority分级授权框架 | 没有真实调用防火墙封禁API |
| FastGPT MCP工具节点 | 草稿已更新 | publish机制没跑通（见下方关键发现） |

### ❌ 未完成

| 模块 | 说明 |
|------|------|
| 演示视频 | 需要3分钟演示视频 |
| 对抗赛准备 | 终审40%权重，需要准备对抗场景 |
| 联动码真实联调 | 联动码获取脚本写好了，但还没真实跑通OpenAPI |

---

## 三、项目文件结构（按数据流顺序）

### 3.1 核心包 `zhulong/`

```
zhulong/
├── config.py              # 【入口】全部配置从环境变量/.env读取，代码零硬编码
├── tools.py               # 工具注册表：SuperAgent/FastGPT/OpenClaw 三端复用
├── mcp_server.py          # MCP工具网关：HTTP(swagger) + MCP(stdio) 双模式
│
├── xdr/                   # XDR平台交互层
│   ├── session.py         #   控制台登录（RSA加密+验证码OCR+CSRF Token）
│   ├── client.py          #   OpenAPI客户端（AKSK签名，读放行/写门禁）
│   ├── aksk.py            #   AKSK签名算法（深信服官方算法）
│   ├── internal_api.py    #   控制台内部API（FastGPT chat等）
│   ├── demo_client.py     #   离线演示客户端（无平台也能跑）
│   └── fields.py          #   告警字段映射
│
├── core/                  # SuperAgent 核心（挑战任务）
│   ├── blackboard.py      #   事实黑板：抽取IP/CVE/哈希/TTP，带来源存档
│   ├── controller.py      #   ReAct控制器：感知→规划→执行→反馈
│   ├── verify.py          #   ★三重门验证（核心创新）：锚定→质疑→复核
│   ├── actions.py         #   分级动作授权：L0打标/L1加白/L2封禁/L3隔离
│   ├── cot.py             #   CoT时间线记录器：每步落盘JSONL
│   ├── relay.py           #   三段式接力：长任务分段执行
│   └── stoploss.py        #   止损治理：停滞检测+预算控制
│
├── knowledge/             # 知识库（进阶任务）
│   ├── cards.py           #   知识卡库：双语2-gram召回+反指纹+经验沉淀
│   ├── hybrid.py          #   混合检索：BM25+向量+RRF重排
│   ├── graph_attck.py     #   ATT&CK STIX图谱：多跳查询
│   ├── rag_eval.py        #   RAG评测脚本
│   ├── insights.json      #   自进化经验库
│   └── seed_cards/        #   种子知识卡（4张）
│
├── llm/
│   └── gateway.py         # 双通道推理：外部OpenAI兼容 → 内置qwen3-32b → mock(CI)
│
├── traffic/               # 流量检测引擎
│   ├── pcap_http.py       #   PCAP解析→HTTP请求/响应
│   ├── webshell_detector.py #   8引擎webshell检测
│   └── llm_fallback.py    #   LLM兜底检测（规则漏检样本）
│
└── eval/                  # 评测
    ├── nta_replay.py      #   NTA回放：pcap→金标
    ├── nta_detect_eval.py #   2337 pcap全量检测评测
    ├── triage_eval.py     #   研判评测：降噪率/准确率/pass^k
    └── selfevolve.py      #   自进化闭环：漏检→蒸馏→回测→入库
```

### 3.2 脚本 `scripts/`

| 脚本 | 作用 | 重要程度 |
|------|------|---------|
| `benchmark_deep_workflow.py` | 10条真实告警全量benchmark | ⭐⭐⭐ |
| `build_alert_triage_workflow.py` | 构建并发布FastGPT深度工作流 | ⭐⭐⭐ |
| `alert_triage_prompts.json` | 三阶段工作流的Prompt配置 | ⭐⭐⭐ |
| `demo_triage.py` | 端到端演示（离线模式可跑） | ⭐⭐ |
| `demo_traffic_triage.py` | 真实pcap→检测→研判→处置全链路 | ⭐⭐ |
| `run_dataset_eval.py` | 数据集评估 | ⭐⭐ |
| `pw_login.py` | Playwright登录XDR平台 | ⭐ |
| `pw_sta.py` | Playwright操作STA探针 | ⭐ |

### 3.3 文档 `docs/`

| 文档 | 内容 | 状态 |
|------|------|------|
| `平台功能详解-XDR与STA.md` | **双平台功能全解**：XDR/STA功能、FastGPT/OpenClaw、OpenAPI、数据集 | ✅ 完整 |
| `01-设计文档.md` | 架构设计、任务映射、关键决策 | ✅ 完整 |
| `02-开发文档.md` | 环境配置、代码导览、开发约定 | ✅ 完整 |
| `03-测试文档.md` | 8项单测、端到端冒烟、NTA评测 | ✅ 完整 |
| `04-总结报告.md` | 比赛总结、量化结果、创新点 | ⚠️ 需更新最新benchmark |

### 3.4 其他

```
agents/fastgpt/           # 4个基础任务智能体编排设计（JSON格式）
  ├── A1_告警误报剔除官.json
  ├── A2_安全运营报告生成官.json
  ├── A3_漏洞排查与闭环官.json
  ├── A4_安全通报调查官.json
  └── app_ids.json        # 智能体ID清单

web/
  ├── cot.html            # CoT证据链时间线可视化（单文件，载入cot.jsonl回放）
  └── dashboard.html      # Web仪表板

tests/
  └── test_core.py       # 8项核心单测
```

---

## 四、关键发现：FastGPT 工作流发布机制

这是项目中最难搞的技术问题，队友必须理解：

### 问题
FastGPT 平台的 API 行为：
- `update` API：修改节点只保存到**草稿(draft)**
- `version/publish` API：返回200但**清空草稿节点**，不更新已发布版本
- `chat` API：用的是**已发布版本**，不是草稿

所以直接修改+发布 = 聊天时还是旧版本。

### 解决方案：copy-modify-copy 策略
```
Step 1: copy 一个已发布的工作流智能体（复制时已发布版本被克隆）
Step 2: update 修改节点（prompt、名称等）→ 只改草稿
Step 3: 再次 copy 修改后的智能体 → 第二次复制将草稿快照为新的已发布版本
```

### 当前智能体ID
- `6a8be7f8fe546c5f33a3804f` — **主力**：烛龙深度工作流（已发布，已测试）
- `6a8af356fe546c5f33a363f2` — MCP工具版（草稿更新但发布没跑通）
- 内置基础模板：`6a6276073fa5afa27e156715`（重保场景自然语言狩猎智能体，6节点）

### 工作流节点结构
```
workflowStart → 告警意图识别 → 告警研判分析 → 研判报告生成 → answerNode
```
- 每个中间节点是 `chatNode` 类型，用 omni-model
- 节点间用 `source-right` / `target-left` handle 连接
- 要加MCP工具节点：需要把 `chatNode` 改为 `tools` 类型（加 `selectedTools` 输出），再加 `tool` 类型节点

---

## 五、核心创新点（3条，比赛评分用）

### 1. 研判结论三重校验门
任何 AI 结论（真实威胁/误报）必须通过三道门才能进入处置流程：
- **锚定门**：关键断言（IP、CVE、哈希）必须逐字出现在原始证据中。编造一个IP即被一票否决、置信归零。
- **质疑门**：独立会话只见证据不见推理，模拟对抗性审查。
- **复核门**：结构化校验，判误报必须有良性解释。

### 2. 分级动作授权
每个处置动作按 `影响面 × 可逆性` 分级：
- L0 打标（完全可逆，≥0.5置信度）
- L1 加白（可逆，≥0.7）
- L2 封禁（部分可逆，≥0.85）
- L3 隔离（不可逆，≥0.90 且必须人工确认）

置信度跳闸触发，自动附带回滚句柄，全程审计。

### 3. 证据链 CoT 时间线
调查每一步（感知/规划/工具/事实/推理/研判/处置）落盘 JSONL，web/cot.html 一键回放，每个结论可回溯到告警ID/日志字段/情报命中。

---

## 六、实测数据（2026-08-24，可复现）

### 6.1 深度工作流智能体 Benchmark

10条真实XDR告警全量测试：

| 指标 | 结果 |
|------|------|
| 成功率 | 10/10 (100%) |
| ATT&CK映射准确率 | 10/10 (100%) |
| 6维质量满分率 | 10/10 (100%) |
| 平均延迟 | 54.9秒/告警 |
| 平均输出 | 1897字符/告警 |

6个质量维度全部100%：攻击分析、风险评估、ATT&CK映射、处置建议、IOC清单、数据表格。

### 6.2 三重门验证引擎

| 指标 | 结果 |
|------|------|
| True Positive | 10/10 (100%) |
| 三重门通过 | 9/10 (90%) |
| 平均置信度 | 0.947 |
| 误报率 | 0% |

### 6.3 RAG 混合检索

| 模式 | Hit@1 | Hit@3 | MRR |
|------|-------|-------|-----|
| BM25 | 65.7% | 81.4% | 0.726 |
| 向量 | 8.6% | 24.3% | 0.157 |
| **混合(烛龙)** | **94.3%** | **95.7%** | **0.950** |

### 6.4 流量检测引擎

| 指标 | 结果 |
|------|------|
| 总样本 | 2337 pcap |
| 整体检出率 | 81.2% |
| 注入类检出率 | 90.2% |
| 自进化后 | 81.2% → 81.7% |

### 6.5 数据文件位置

| 数据 | 文件 |
|------|------|
| 10条真实告警 | `logs/saved_alerts_report.json` |
| Benchmark结果 | `logs/benchmark_deep_workflow.json` |
| 检测报告 | `logs/detect_report.json` |
| RAG评测 | `logs/rag_eval.json` |
| 自进化曲线 | `logs/evolution_curve.json` |
| LLM兜底结果 | `logs/llm_fallback.json` |

---

## 七、比赛评分对照

| 评分项 | 分值 | 完成情况 | 预估得分 |
|--------|------|---------|---------|
| 基础任务：场景化智能体 | 70 | ✅ 深度工作流+三重门引擎+四智能体设计 | ~55-65 |
| 进阶任务：知识增强+RAG | 20 | ✅ 混合检索94.3%+知识卡+ATT&CK图谱 | ~15-18 |
| 挑战任务：超级智能体 | 10 | ⚠️ CoT有、ReAct框架有，闭环不完整 | ~4-6 |
| **初审总分** | **100** | | **~74-89** |

终审 = 现场评委60% + 对抗赛40%

---

## 八、队友如何快速上手

### 8.1 5分钟跑通
```bash
cp .env.example .env
# 编辑.env，填入 XDR_BASE_URL / XDR_USER / XDR_PASSWORD
pip install -r requirements.txt
python scripts/demo_triage.py          # 离线演示模式，不需要平台
```

### 8.2 10分钟跑通平台测试
```bash
# 配置好.env后
python scripts/benchmark_deep_workflow.py    # 10条真实告警benchmark（约10分钟）
python scripts/test_alert_triage_nonstream.py # 单条告警测试
```

### 8.3 理解代码的顺序
1. 先读本文件（ARCHITECTURE.md）
2. 读 `zhulong/config.py` — 理解配置体系
3. 读 `zhulong/core/verify.py` — 理解三重门（核心创新）
4. 读 `zhulong/core/controller.py` — 理解ReAct流程
5. 读 `scripts/build_alert_triage_workflow.py` — 理解FastGPT工作流构建
6. 读 `zhulong/knowledge/hybrid.py` — 理解RAG混合检索

### 8.4 给AI读的提示
把整个仓库丢给AI后，让它这样读：
```
1. 先读 ARCHITECTURE.md 理解全局
2. 读 zhulong/core/verify.py 理解核心创新（三重门）
3. 读 zhulong/core/controller.py 理解执行流程
4. 读 scripts/benchmark_deep_workflow.py 理解测试方法
5. 读 docs/ 下的四份文档理解设计/开发/测试/总结
```
