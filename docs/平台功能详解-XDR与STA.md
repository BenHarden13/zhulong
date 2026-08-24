# 深信服安全平台比赛物料总结文档

> 本文档汇总工作目录 `D:\挑战杯物料` 中全部资料，涵盖两个平台的访问方式、功能模块详解、AI 共创模块、开放接口、数据规范与测试数据集，供比赛备赛使用。
>
> 整理日期：2026-08-23

---

## 目录

1. [平台访问信息总览](#一平台访问信息总览)
2. [XDR 平台功能详解](#二xdr-平台功能详解)
3. [STA 探针平台功能详解](#三sta-探针平台功能详解)
4. [AI 共创模块（FastGPT + OpenClaw）](#四ai-共创模块fastgpt--openclaw)
5. [内置大模型算力服务实测](#五内置大模型算力服务实测4090d-3并发)
6. [OpenAPI 开放接口对接指南](#六openapi-开放接口对接指南)
7. [DSP 安全告警日志外发规范](#七dsp-安全告警日志外发规范)
8. [NTA 测试数据集说明](#八nta-测试数据集说明)
9. [自动化脚本与已产出数据文件](#九自动化脚本与已产出数据文件)
10. [比赛可用能力清单与建议](#十比赛可用能力清单与建议)

---

## 一、平台访问信息总览

| 项目 | XDR 检测响应平台 | STA 潜伏威胁探针 |
|---|---|---|
| **访问地址** | `https://XDR_HOST:1443` | `https://XDR_HOST:2443` |
| **用户名** | `admin` | `admin` |
| **密码** | `$XDR_PASSWORD` | `$XDR_PASSWORD` |
| **协议** | HTTPS（自签名证书，浏览器需点击"继续前往"） | HTTPS（自签名证书） |
| **产品版本** | XDR 2.0.20（分布式版） | STA 3.0.91 |
| **角色定位** | 安全分析/运营/响应的中枢平台（大脑） | 旁路流量检测探针（传感器），向 XDR 上报日志 |

### 1.1 登录流程（Web 手动登录）

1. 浏览器打开平台地址 → 出现证书告警 → 点击「高级」→「继续前往」（不安全）
2. 输入用户名 `admin`、密码 `$XDR_PASSWORD`
3. 输入图形验证码（4 位字符）
4. 登录成功进入控制台

### 1.2 登录流程（API 自动化登录，已在脚本中验证可行）

XDR 登录采用 **RSA 加密密码 + 图形验证码 + CSRF Token** 三重机制：

```
① GET  /ngsoc/AUTH/api/v3/publicKey      → 返回 RSA 公钥（DER 格式 base64）
② GET  /ngsoc/AUTH/api/v3/verifyCode     → 返回验证码图片（需 OCR）
③ POST /ngsoc/AUTH/api/v3/login          → 提交登录
```

关键实现细节（来自 `xdr_login.py` 等脚本实测）：

- 密码用公钥 **RSA/PKCS1v15** 加密后 base64 编码提交；
- 验证码用 `ddddocr` OCR 识别，单次准确率约 50%，**必须用"新会话+重新取公钥"的重试循环**（最多 10 次）；
- 每次验证码尝试都要新建 Session 并重新获取公钥（否则校验失败）；
- 登录请求头需带 `x-csrf-token` 与 `apisix-csrf-token`（值取自 Cookie 中的 `x-csrf-token`）及 `X-Requested-With: XMLHttpRequest`；
- 登录成功后会话 Cookie：`x-csrf-token`、`captcha`、`sid`。

> ⚠️ 平台网关为 APISIX（OpenResty），未登录访问任意 API 会返回 Vue SPA 的 HTML 回退页而非 404，判断接口是否存在要看返回是 JSON 还是 HTML。

---

## 二、XDR 平台功能详解

深信服可扩展检测与响应平台（XDR）是整套方案的中枢，负责汇聚探针/EDR 等组件数据，进行检测分析、告警研判、事件调查与自动化响应。

### 2.1 监控（总览 / 大屏 / 报表）

**总览**：登录首页即安全态势总览。展示：
- 威胁原始日志量 → 告警量 → 安全事件量的漏斗消减效果（体现 XDR 关联降噪价值）
- 组件接入状态（在线/离线/告警设备数）
- 待处置安全事件 TOP5、风险资产分布、XTH 云端威胁狩猎分析、智能对抗统计
- 开启「安全 GPT 值守」后可跳转值守帮助文档

**大屏**（内置 4 块，支持投屏 F11 全屏，建议谷歌浏览器、4 核 8G 以上电脑）：
| 大屏 | 用途 |
|---|---|
| 全网安全能力监控大屏 | 展示"标准化日志→安全告警→安全事件"逐层过滤能力，含特征规则/基线异常/终端 IOA/云端检测/AI 引擎/XTH 等检测方式贡献占比 |
| 安全运维大屏 | 待办事项（待处置事件、风险资产、修复优先级脆弱性、待处置工单）与工作进展（处置次数等），支持 24 小时/一周/一月维度 |
| 安全告警态势大屏 | 告警态势可视化投放 |
| 资产态势大屏 | 资产风险可视化投放 |

操作路径：大屏左上角齿轮设置统计周期与单位所在地；右下角按钮一键投放。

**可视化中心**：自定义可视化组件、仪表盘（内置安全告警仪表盘、风险资产仪表盘）、报表。图表类型支持条形图、趋势图、饼图、表格、指标卡、Markdown；数据集包含安全告警视图、资产视图、风险资产视图、脆弱性风险视图。仪表盘可「发布至监控大屏」。

### 2.2 检测响应（核心分析处置模块）

#### 安全事件处理
- 安全事件 = 多条告警经关联分析聚合后的"攻击故事线"，代表已被入侵的威胁
- 列表支持 24h/7d 频率统计、15 秒~5 分钟自动刷新（重保场景免手动刷新）
- 过滤：简易模式勾选字段过滤（如按资产组）；专家模式支持 **SPL 语法**（如 `like` 运算符过滤冰蝎相关事件）
- 事件详情：完整攻击故事线、ATT&CK 矩阵覆盖情况、该资产历史攻击关联、关键进程举证（IOA）、告警时间轴回溯攻击路径
- **处置操作**：
  - 标记状态（待处置/处置中/挂起/忽略等）
  - 一键遏制：自动提取事件中外网攻击 IP 与恶意域名，联动 AF 防火墙/EDR 快速封禁，成功后状态变「已遏制」，详情在响应管理查看
  - 发起工单：走预定义流程流转
  - 执行 SOAR：按剧本自动化响应
  - 威胁根除：联动端侧删除进程、注册表、WMI 等持久化项
- 威胁模拟：右上角「功能说明→威胁模拟」可生成内置样例告警/事件，用于演示与测试（**比赛演示利器**）

#### 安全告警分析
- 告警是单条检测引擎输出，9 类威胁定性：脆弱性风险、邮件攻击、终端……（含弱密码、未授权访问、未修复漏洞等业务风险类）
- 支持等级（严重/高危/中危/低危）、三级分类标签、攻击结果（失陷等）、资产组等多维过滤
- 处置动作：标记状态、封禁地址、隔离主机、处置文件、信任文件、加白名单、发起工单、执行 SOAR；右键菜单含复制单元格等小工具
- **安全 GPT 解读**：约 80% 的告警支持 GPT 一键解读（IPS、黑客工具、IOC、WAF 类均覆盖），给出研判结论、攻击原理、处置建议；终端命令行类告警也支持解读
- 可配置重点关注告警属性（右侧齿轮）

#### 风险资产分析
- 以资产为主视角聚合其关联的事件/告警/脆弱性，展示风险等级、ATT&CK 覆盖，支持从资产维度评估安全能力短板并做针对性缓解

#### 智能响应
- 针对病毒、挖矿等高置信度事件自动闭环处置（评分机制融合引擎、威胁情报、规则库、专家结论与云端算力）
- 示例：某网段主机再次感染病毒时自动联动组件拦截，无需人工

#### 响应管理
统一管理各类处置动作的落地情况：封禁地址、隔离主机（含恢复访问）、处置文件、信任文件、白名单等。

### 2.3 风险管理（脆弱性治理）

- **多源采集**：支持 CWPP、EDR、SIP、云镜等深信服组件上报；**支持绿盟 RSAS 报告导入、深信服 TSS 扫描报告手动导入**；支持手动新增
- **脆弱性视角**：漏洞、弱密码、基线三类；每条含修复优先级 VPT 评级（结合资产优先级），指导"先修哪个"
- 处置状态流转：待处置 → 处置中 → 处置完成（已修复/已缓解）；支持打标签「待我处置」「工单处理」衔接工单
- **风险应用**：基于资产 agent 上报软件清单匹配内置风险应用列表（25 种检测，覆盖主流入侵入口）
- **攻击面**：存活探测扩展发现端口开放情况，呈现资产暴露面
- 资产视角统计图表：修复优先级分布、脆弱性统计、资产脆弱性 TOP5

### 2.4 资产中心

- **资产总览**：快速评估资产总量、类型分布、风险概况；支持一键「资产体检」（风险等级、ATT&CK 图谱命中、威胁实体、攻击面、潜在风险统计）
- **资产管理**：台账（IP 范围定义：管理 IP 范围=内网资产判定依据）、未知资产（有数据但未入库，需甄别入库）、历史资产
- 操作：IP 范围定义、退库配置、责任人管理（部门树+责任人，资产关联责任人提升管理水平）、导入/导出（Excel 模板）、自定义属性、标签管理、字段优先级拖拽
- 内置快捷搜索语法按资产类型/重要级别/操作系统/数据源快速定位主机
- 数据源接入：自有产品接入、第三方产品接入（第三方品牌设备）、自建 CMDB（华为/华三等）、准入设备联动、Excel 台账导入

### 2.5 配置管理

| 子模块 | 功能 |
|---|---|
| 操作日志 | 平台自身操作审计 |
| 自定义告警 | 自定义 **IOA 规则**（进程链行为，如"用户查询域控相关命令"、"powershell 下载可执行文件"）与 **IOC 规则**（情报指标，如"浏览器访问挖矿域名"），命中生成告警并可聚合成事件 |
| 关联分析 | 数据接入 + 100+ 内置分析规则，对网络安全日志/第三方日志/审计日志做规则检测生成告警（需 siem 授权）；支持自定义事件生成 |
| 产品接入 | **自有产品接入**（AF/EDR/SIP/STA 等深信服设备上报告警、事件、资产、攻击面）；**第三方接入**（第三方资产设备 + 第三方 SOAR 应用） |
| 账户权限 | 角色/账户管理，**数据分权**：绑定角色的账户仅能查看其管理范围内的告警、事件、脆弱性、总览/大屏/报表、SOAR、工单数据 |
| 通知设置 | 安全事件与热点漏洞预警通过**微信公众号推送**（按事件类型/等级/标签筛选）；多位管理员可在深信服云图绑定 |
| 系统设置 | 见下节"开放性" |

### 2.6 系统设置 → 开放性（对外集成重点）

位置：`配置管理 → 系统设置 → 开放性`

- **生态开放**：与第三方平台做数据通信和响应联动，传输方式包括 **kafka、syslog、SNMP Trap、FTP、SFTP**
- **RestfulAPI 对接**：需配置平台 IP 和**联动码**；联动码用于**数据权限划分**（不同联动码可见不同数据范围，保障安全）
- **联动码管理**：点击「新增」配置联动码权限（选择可访问的数据范围）；同时提供**数据开放文档和 OpenAPI 文档下载**（即本目录两个 zip 文件的来源）
- SIEM 第三方数据源接入支持 Syslog/Kafka/SNMP Trap/FTP/SFTP 五种方式接收，接收后在日志检索"第三方日志"中可查

### 2.7 APP 中心

#### 深信服 SOAR（安全编排自动化响应）
- 原理：宿主机产生事件/告警 → API 上报 SOAR → 匹配剧本 → Kafka 发给工作流引擎 → 按节点执行 → WebSocket 通知
- **剧本管理**：可视化画布拖拽编排；节点类型包括**动作节点、剧本节点（复用子剧本）、过滤节点（and/or/not）、决策节点（if/else 分支）、人工审批节点**；常量定义（IP 组等）
- 执行方式：自动执行（事件命中条件触发）/ 手动执行（人工流转进剧本）
- 内置剧本样例：「半自动化通用攻击事件处置闭环」等；示例场景"主机发起扫描告警处置"完整案例见手册
- 待我处置（人工审核节点任务）、执行历史查询
- **应用管理**：默认内置 50+ 应用（AF、EDR、迪普防火墙等各类安全设备的联动动作应用），支持导入定制应用

#### 深信服流程工单
- 为安全事件/告警/脆弱性提供流程化处置流转（从事件直接发起工单）
- 基于 VUE + BPMN 图形化流程编排，自由拖动配置
- 人员管理、角色分配、我的工单
- 通知方式：各节点可配邮件/短信通知；动作名称定制

### 2.8 安全 GPT（三大形态）

| 形态 | 说明 |
|---|---|
| **安全 GPT 检测**（检测大模型） | 基于 HTTP 流量/代码/安全日志预训练的安全垂直模型。覆盖 SQL 注入、命令执行、Java 代码注入/反序列化、PHP 反序列化、目录遍历等 Web 攻击检测；不区分 Web 底层语言、一个模型通用；能还原混淆代码（自动去无意义字符）；支持 **0day 检出**（2023 HW 案例）；对攻击成功与否、是否误报做多轮对话解读研判 |
| **安全 GPT 智能值守** | 7×24 小时自动驾驶式值守：自动调查、分析、研判全生命周期 job（资产漏洞治理→威胁检测→告警事件闭环→处置调查→总结汇报）。宣称减少 92% 手动操作、提升 80% 高对抗攻击识别、MTTD/MTTR 减少 85%、节省 95% 分析时间。入口在总览页面"自动驾驶"引导 |
| **安全 GPT 辅助运营**（副驾驶对话框） | 自然语言交互完成：流量研判、事件解析、日志关联、安全建议生成、威胁检测。具体能力：① 资产多维统计查询（接 EDR/NDR/CMDB 后更准，输出 MarkDown/表格/饼图）② 告警解读（80% 覆盖）③ 终端命令行告警解读 ④ 恶意文件分析（虚拟执行+专家解读，导出 PDF）⑤ IOC 情报类告警深度解读（自然语言+图片+链接）⑥ 漏洞排查（全网资产漏洞排查、表格/Markdown 展示）⑦ 告警查询统计分析 ⑧ 事件故事线详细解读 ⑨ 攻击调查与威胁情报查询（攻击者 IP 曾攻击过谁）⑩ 安全趋势统计（柱状图/趋势图+总结）⑪ 安全知识问答（webshell 上传是什么等，可举例给代码）⑫ 推荐问题（解读告警后给出追问推荐） |

### 2.9 其他能力

- **日志检索**：三种视图——安全检测日志（网络/终端）、流量审计日志、第三方日志（SIEM 接入的外部设备日志）
- **XTH 云端威胁狩猎**：海量灰度规则+多引擎云端挖掘隐藏威胁（增值授权）；机器鉴定自动审核 + 专家分析；移动运营小助手
- **攻防百宝箱**：全局威胁狩猎快速调查溯源，威胁情报与实体检索自动统计分析，比专家模式门槛更低
- **日志分析模块 SIEM**（增值授权）：接入第三方品牌网络安全数据统一呈现与分析
- **物联网安全管控**（增值授权）：物联网终端资产管理/安全管理/持续监控，联动 AF 防护
- **旁路阻断**（STA 侧）：对 IPv4/v6 TCP 连接和 DNS 域名请求阻断，生效时间可选 24h/7 天/30 天/永久/自定义

### 2.10 授权体系

- **基础项**（平台基本授权）：安全事件、安全告警、日志检索、资产、攻击面等基本功能
- **增值项**：高级漏洞管理、第三方日志分析模块（siem）、XDR 性能扩容、自有组件授权接入服务、威胁情报服务、安全事件深度挖掘 XTH、XTH 移动运营小助手（均有时间限制）
- **应用中心授权**：物联网安全管控模块、SOAR 模块、自定义工单流程模块
- 相关 API：`POST /api/xdr/v1/incidents/gpt/isenabled`（查询 GPT 授权状态）

---

## 三、STA 探针平台功能详解

SANGFOR STA（潜伏威胁探针）**旁路部署**采集镜像流量，分析生成安全日志上报 SIP/XDR。手册以 STA-100-B420 为例，适用于全部型号。

### 3.1 部署与硬件

- 型号：STA-100-B420/B440/C640/D642/E642/F842/G884（功率 250W~760W）
- 接口：CONSOLE 口（开发调试用）、MANAGE(ETH0) 管理口（千兆电口，出厂 IP **10.251.251.251/24**）、ETH1-3 千兆电口、ETH4-5 千兆光口
- 接线：MANAGE 口接局域网配置管理；镜像口接收交换机镜像流量（镜像方向需 **both**）
- 首次登录：本机配 10.251.251.x 同网段 IP → 访问 `https://10.251.251.251` → 默认账号 admin/admin（本环境已改为指定密码）

### 3.2 运行状态

系统状态（CPU/内存/磁盘/威胁数）、会话监控（实时/24h/7天并发与新建连接数）、吞吐量（旁路只看实时接收，发送恒为 0）、应用层流量分布与趋势、接口状态、**安全感知系统连接状态**（与 SIP/XDR 的对接心跳）。
注意：STA 显示的"威胁数"≠SIP 侧安全事件数。

### 3.3 网络配置

- 物理接口：路由口（管理与传输）vs 镜像口（收流量）；路由口可配允许 ping、IPv4/IPv6；10.251.251.251/24 不可删但可加 IP
- 路由：旁路部署仅需配一条**默认路由**到网关即可回程通信
- SNMP：V1/V2/V3 + SNMP Trap 主动上报（热启动、网口状态、配置更新、内置库更新、链路检测，OID 可查）
- DNS 配置

### 3.4 对象定义（策略的前置对象）

| 对象 | 用途 |
|---|---|
| 自定义应用 | 自定义应用识别特征（方向/协议/目标端口/IP），补充内置库没有的应用。建议带端口/IP/域名等精确条件，避免与内置规则冲突导致审计失效 |
| 自定义规则库 | 三类：自定义 Web 应用检测规则库、自定义 IPS 规则库（协议+端口+正则）、自定义登录规则库（定义账号/密码参数字段用于弱口令检测）。置灰不可编辑的规则是从 SIP 平台同步来的，需回 SIP 改 |
| 服务 | 预定义服务只读；自定义服务（TCP/UDP 单端口或范围、ICMP type/code、"其它"协议号如 47 GRE/89 OSPF）；服务组 |
| IP 组 | IPv4 地址组（域名需先解析为 IP），供内网资产范围与违规访问策略调用；支持 Excel 导入导出 |
| 内网资产 | 发现内网服务器/客户端。[高级配置]可勾选自动识别，或限定在自定义服务器/客户端 IP 组范围内。范围外仍有一批默认内网判定逻辑（同前两段网段访问 DNS、访问公有 DNS、前三段相同访问服务器、源 IP 访问 TOP100 网站、搜索引擎爬虫识别、上网场景应用识别） |
| 时间计划 | 循环时间段（周期×一天内时段），供违规访问策略引用 |

### 3.5 策略管理（核心检测策略）

- **违规访问**：黑白名单匹配内网主机访问合规性（白名单记录放行访问，黑名单检测违规）。要素：防护对象 IP 组 + 开放服务 + 允许/禁止访问的 IP 组 + 时间计划 + 日志选项（上传 SIP）。默认白名单记录所有访问；策略自上而下匹配，可置顶调优先级；支持 Excel 导入导出
- **安全策略**（需勾选启用，点「设置」进详细配置）：
  - 网站攻击检测：SQL 注入、XSS、网页木马、网站扫描、WEBSHELL、CSRF、系统命令注入、文件包含、目录遍历、信息泄露、WEB 整站系统漏洞、WAF 云防护；检测端口可自定义（HTTP/FTP/MYSQL/TELNET/SSH 默认+HTTP 自动识别）
  - 高级配置：FTP 弱口令防护、WEB 登录弱口令防护、WEB 登录明文传输检测、口令暴力破解防护（FTP 勾选即可；HTTP 需填登录 URL 路径 + 爆破次数阈值）、数据泄密防护（敏感信息组合策略：多个敏感信息"与"成一个模式，模式间"或"；命中次数按 IP 或按连接统计；源 IP 识别支持 Cdn-Src-IP/X-Forwarded-For/Clientip/X-Real-IP）
  - 漏洞利用攻击检测（IPS）：按保护的服务类型勾选漏洞类型；防暴力破解协议选择；恶意软件类型选择
  - 僵尸网络检测：木马远控、恶意链接、异常流量
  - 业务弱点发现：服务器漏洞等脆弱性
  - 主动 IP 扫描：主动探测内网确认开放服务（默认被动流量识别；开启有风险提示）
  - 网络拓扑扫描：网络设备拓扑绘制
  - 白流量过滤：明确可信域名/IP 流量过滤减负（默认开启）
  - **一键 POC 模式**（3.0.57+）：POC/PK 场景一键开启最全检测功能（日常检测模式 vs POC 测试模式切换）——**比赛演示/测试必备开关**
- **审计白名单**：五元组加入白名单不审计（在 SIP 平台添加自动同步）；3.0.87 起支持过滤安全日志（只出不生成安全日志，审计日志不受影响）

### 3.6 系统

- 系统配置：系统时间/时区/NTP、网络参数（IPv4/IPv6 双栈开关需重启）、控制台配置（设备名称便于 SIP 识别；**SSH 后台开关**——原厂工程师排查用，建议平时关闭）、序列号授权状态（设备序列号有效才解析安全日志；软件升级序列号、规则库升级序列号各自独立）、acheck 巡检、系统升级（默认经 SIP 升级，也可导包；3.0.89 起新老架构统一 bin 包）、系统策略（**性能过载保护** 3.0.87+：三级降级保核心功能——1 级关文件审计/部分协议审计/非核心检测模块，2 级再关攻击 PCAP 审计，3 级再关非核心语法语义检测引擎；低速降级 5%≤丢包<15% 持续 5s 触发 1-2 级，中速降级丢包≥15% 持续 20s 触发第 3 级；cpu≤80% 且丢包≤0.5% 持续 900s 恢复。POC 模式下此功能不生效）
- 管理员账号：普通管理员（全模块）、**三权分立**（系统管理员=基础网络与非安全策略 / 安全管理员=安全策略 / 审计管理员=仅查系统故障日志），页面级查看/编辑权限
- 沙盒设置：对接安天追影/深信服全流量威胁分析-文件威胁鉴定器/深信服文件威胁分析系统，文件送沙箱动态分析回传
- 第三方平台：目前支持 **kafka** 对接（服务器列表 IPV4:端口 多个随机负载、通用主题+独立主题、日志配置）
- 云工作负载保护平台：接收 CWPP 转发的流量（勾选启用）
- **数据上报平台**（重点）：
  - 安全感知平台（SIP）对接：感知系统地址 + 端口 4430 HTTPS 加密传日志；支持两台 SIP（主平台取配置）；连通测试
  - 上报模式五种：**标准模式**（安全检测日志+访问检测中的风险/违规访问+DNS/SMB/邮件/AD 协议审计）/ **精简模式**（专网省带宽，仅安全检测日志）/ **高级模式**（全量：安全检测+访问检测+协议审计，占资源高）/ **局域网模式**（横向流量检测：漏洞利用攻击+SMB 审计）/ **自定义模式**（任选）
  - SaaS XDR（云图）对接：一键对接/接入码/账号密码三种方式；客户 ID+接入 ID+接入密码在云图生成；需勾选云安全计划；需放通对应域名端口；时间需同步
  - 分布式 XDR 对接：填 XDR 业务口 VIP + 客户 ID/接入 ID/接入密码（在 XDR 配置管理→产品接入→自有产品接入生成）；状态未激活→在线
  - 数据安全大脑对接：3.0.79-伪装成 SIP 做 aksk 对接（直接填 IP）；3.0.87+ 独立配置位，支持 http kvd 日志与 HTTP/EMAIL/FTP 协议文件上传
  - 高级设置：默认审计 2M 大小文件
- 旁路阻断：IP/域名阻断（新架构探针支持），详见上文

### 3.7 系统维护

- 库升级：特征库经 SIP 升级（TCP 4488）
- **抓包取证**：控制台直接抓包；内核抓包（过内核的数据）vs 接口抓包（网卡原始数据）；可限制 pcap 大小
- **包回放**：内置报文回放工具，还原网络攻击验证检测效果，无需搭复杂环境——**配合本目录 NTA 数据集做比赛演示的核心手段**。3.0.87+ 支持批量：pcap/pcapng/cap 单文件或 zip 打包导入，单次 ≤500MB、≤200 个包。注意：回放数据不会发送到物理网络
- 备份与恢复：每日凌晨自动备份保留一周；本地文件恢复；一键恢复出厂
- 系统故障日志：各模块运行状态日志（最多存 7 天循环）
- 命令行控制台：前台执行部分运维命令
- SNMP：导出 MIB 库；V1/V2 团体名；V3 用户认证加密；Trap 目标配置
- 重启网关/服务

---

## 四、AI 共创模块（FastGPT + OpenClaw）

AI 共创模块是 XDR 上的 AI 应用层，分两个引擎：**FastGPT**（智能体编排平台）与 **OpenClaw**（Agent 执行引擎）。从 XDR 导航进入。

### 4.1 FastGPT 部分

#### 平台资源体系
- **智能体**：内置智能体（不支持直接编排，仅模板置顶展示；复制副本后可编排发布）+ 外部智能体（新增【工作流 Agent / 对话 Agent】两种类型，或导入 FastGPT 标准 Json，低版本兼容问题用「检查清单」排查）
- **工具库**：
  - 内置 MCP 服务：【安全模型工具】【网络安全工具】两大类；可将内置 MCP 能力"开始使用"生成 MCP URL 开放给外部系统（妥善保管勿泄漏）
  - 内置系统工具（插件）：FastGPT 官方认证插件，可通过【导入/更新差距】升级
  - 自定义工具三种：外部 MCP 服务器（填名称+端点 URL）、外部 HTTP API 接口（OpenAPI-Swagger Schema，**可根据 XDR 开放接口文档自由创建工具**）、封装工作流为工具

#### 七个内置智能体速览

| 智能体 | 能力 | 关键依赖 |
|---|---|---|
| 安全运营报告生成 | 指定时间(≤180天)+单一资产组（含子组）+维度（事件/告警/漏洞/弱密码），生成图文安全运营报告，可下载 docx；受上下文限制不支持追问 | XDR 接口型 MCP 工具 |
| 安全通报调查 | 上传通报文件自动提取 IP/域名威胁实体，单个实体自动调查分析（关联分析→威胁评估→结论）；可扩展 HTTP 请求节点接封禁系统 cURL 实现自动封禁 | 文档提取依赖模型能力 |
| 安全运营考核出题 | 自然语言或上传内部制度文档，生成 20 题 markdown 试卷（10 单选+5 判断+5 多选）；题型数量分数可在提示词调整 | — |
| 流量检测 | 输入 http_request/http_response（必填）+user_query，调用 attacktype_攻击分类（12 分类枚举）与 attackstate_攻击成功判断（尝试0/失败1/成功2），输出结构化安全分析报告；数据可从 XDR→安全告警分析导出表格获取 | **检测 GPT 授权**；检测大模型+安全大模型（安全语料微调+专家 CoT） |
| 热门漏洞排查 | 三种查询：热门漏洞（≤90 天默认 30 天）、高危害漏洞（≤7 天）、全量漏洞情报（≤7 天，支持 SF/CVE/CNVD/CNNVD 编号或模糊名称，单次 ≤100 个，topk ≤200）；支持表格上传漏洞列表；输出统一格式排查报告（汇总图+逐条详情） | 漏洞信息查询 MCP（蓝军情报） |
| 漏洞降噪 | 输入 XDR 资产 IP 列表（自然语言/表格，≤50 个）或三方漏扫 Excel 结果，经 vuln_vpt_tool 按 VPT 决策值（0 过滤/1 保留）降噪输出报告；支持追问降噪逻辑 | XDR 脆弱性 MCP + 蓝军漏洞 MCP |
| 钓鱼演练 | 交互式对话创建演练任务/查看进度/生成报告/停止任务；可让智能体生成钓鱼邮件内容 | 外网钓鱼演练平台账号 |

#### 必须放通的域名（离线环境需注意）

| 域名:端口 | 用途 | 依赖的智能体 |
|---|---|---|
| mcp.sec.sangfor.com.cn:31443 | 漏洞治理能力 | 热门漏洞排查、漏洞降噪 |
| wiki.sec.sangfor.com.cn:443 | 获取唯一 apikey | 同上 |
| adminx.nskws.com | 钓鱼演练平台 | 钓鱼演练 |

#### 发布渠道
免登录发布（嵌入已有门户）+ API 发布。

### 4.2 OpenClaw 部分

#### 初始化配置（首次进入必做）
1. **AI 模型配置**：OpenClaw 的大脑，支持一次配多个模型。**官方明确提示："XDR 内置的 qwen3-32b 模型在性能和效果上都不适用于 OpenClaw，不建议使用此内置模型"** —— 建议接最新最大参数官方满血模型（MiniMax Token Plan / 阿里百炼 Coding Plan 订阅性价比高）；自建模型建议 ≥ qwen3.5-35BA3B 非量化。apikey 必填（自建模型无鉴权可随意填）
2. **IM 配置**（可选）：企业微信 / 飞书智能机器人 clientID+clientSecret；不用 IM 可直接在 OpenClaw 内部对话
3. **外网地址**：接入集群外部工具（MCP/Hook API）需配置域名/IP 白名单放通

前提：与模型平台、IM 网络互通；XDR 运维 DNS 正常解析。

#### 五大功能模块
聊天（IM 记录同步、会话中无感切模型）、控制、代理、设置、FastGPT 管理。含 Agent 聊天、资源监控、定时任务创建、配置修改、Skills/知识库/MCP 工具管理。

#### Skills 技能体系
- Anthropic 定义：Skill = 封装特定任务指令集的文件夹，学一次处处复用
- **内置 Skill**（网络安全方向）：
  - `soc-security-investigation`：自然语言转 HTTP 请求查 XDR 告警/事件/资产/脆弱性（趋势、主机关联、高危暴露、未修复漏洞、弱密码、责任人画像）
  - `fastgpt-knowledge-base`：检索 FastGPT 知识库问答
  - `mcporter`：mcporter CLI 管理/调用 MCP 工具
  - `self-improving-agent`：自我改进学习机制
  - `skill-creator`：创建/编辑/改进技能
  - `skill-vetter`：技能安全审查（危险信号/权限范围/可疑模式）
- 安装：ClawHub 下载 zip → 对话框上传 → 指示安装（建议先 skill-vetter 审查）
- 加载优先级：`<workspace>/skills` → `<workspace>/.agents/skills` → `~/.agents/skills` → `~/.openclaw/skills` → 内置 Skills → skills.load.extraDirs；同名时工作区优先于内置全局
- 禁用：代理→技能→Disable（元数据不再写入提示词，省 Token）；内置 Skill 不持久化，容器重启恢复原样，要改需先复制到自己工作区
- 目录结构：`app/skills`（内置）、`home/node/.openclaw/workspace-ai-security-manager(AI 安全经理)/skills`（工作区）

#### 记忆与核心文件
- 记忆：`MEMORY.md` 长期记忆（每次私信会话加载）+ `memory/YYYY-MM-DD.md` 每日笔记（今明两天自动加载）；自然语言增删查
- 可视化编辑核心文件：AGENT.md（工作流）、SOUL.md（性格风格）、TOOLS.md（本地工具映射约定）、IDENTITY.md（身份）、USER.md（用户画像）、HEARTBEAT.md（定时任务，默认空）、MEMORY.md

#### 知识库
RAG Embedding 方案：上传文档 → 选择分块方式 → 数据预览（不满意可重来）→ 开始上传（Embedding 向量化索引）；搜索测试页验证检索效果后再交给 Agent 使用。对话中建议用"知识库"关键词明确指示。

#### MCP 工具管理
- **内置 MCP 工具**（六大类）：网络安全数据查询（告警/事件/漏洞/弱密码/资产，develop-apex）、蓝军漏洞治理（外网漏洞情报查询）、运营大模型（安全运营 AI 顾问）、辅助驾驶（告警事件解读研判、威胁实体调查分析）、检测大模型（攻击状态/攻击类型检测）、自由数据查询（事件/告警/脆弱性/资产/威胁实体数据查询工具+数据库代理+流量检测）
- 我的工具默认五个；工具详情问号弹窗看入参
- **MCP 服务开放**：把 XDR 内置 MCP 工具选择性对外开放，创建后【开始使用】获取接入地址/脚本；⚠️ 使用自签名证书，客户端必须**关闭 SSL/TLS 证书校验**
- 外接 MCP：新建→填 MCP 地址和鉴权→解析测连通→执行调试→被 Agent 识别

#### 安全机制
- 沙箱执行权限：Agent 执行工具时创建沙箱（初次约 30 秒建起，长期存在）；实测 CVE-2026-31431 Copyfailed 利用代码在沙箱无法提权（XDR 普通容器可以）
- 沙箱网络白名单：默认只许访问模型地址，其他需主动放通
- 自带意图识别：恶意提权请求会被前置过滤
- IM 访问白名单：首次接入 IM 默认无人可对话；需把用户唯一 ID 加入初始化配置才可交互（群聊同样生效）

#### 恢复出厂
一键回滚重置所有文件至出厂（Agent 文件/记忆/外部 Skill/IM·MCP 配置全丢）。文件挂载宿主机：`/data/bigdata/local-path-provisioner/pvc-xxx_openclaw_openclaw-pvc/`，需要保留请先备份。

#### mcporter 调用示例
```bash
NODE_TLS_REJECT_UNAUTHORIZED=0 mcporter config list
NODE_TLS_REJECT_UNAUTHORIZED=0 mcporter config add FastAI-mcp xxx
NODE_TLS_REJECT_UNAUTHORIZED=0 mcporter list <服务名>
NODE_TLS_REJECT_UNAUTHORIZED=0 mcporter call <服务名>.<工具名> xxx
```

#### POC 演示旅程建议（官方给的剧本）
1. 自由问答查数 → "最近 2 天有哪些我需要关注的告警？" → 顺势讲安全机制（IM 白名单/网络白名单）
2. 给模板固化成 SKILL → "后续让你整日报都按这个模板来，生成个无工具的 SKILL" → "生成 2026 年 5 月 5 日的日报"
3. 自由问答后追问："上述失陷资产 x.x.x.x 的详情发给我"
4. 通过 IM 直接输出企微文档报告（依赖企微文档官方 MCP：qyapi.weixin.qq.com 需放通+授权，企微文档单次授权有效期 7 天）
5. 长对话展示（基于 minimax2.7）

---

## 五、内置大模型算力服务实测（4090D，3并发）

> 即宣传口径"安全算力服务 4090D（3并发）"。实测结论如下。

### 5.1 架构事实

- GPU 跑的是 XDR 内部 Kubernetes 集群里的模型服务（集群内域名形如 `*.platform.svc.cluster.local`），**没有对外 SSH，也没有原生 OpenAI 兼容端点**，只能通过 FastGPT 封装的 MaaS 接口调用
- FastGPT 模型列表接口 `/apex/fastgpt/api/core/ai/model/list` 返回 3 个激活的 Sangfor 自定义模型：

| 模型 model 名 | _id | 类型 | 说明 |
|---|---|---|---|
| `omni-model` | 6a627606fff3f5aec8d3909a | LLM | 显示名 **qwen3-32b**，contextToken 32768，无视觉，functionCall 有但 toolChoice 无 |
| `rerank-model` | 6a627606fff3f5aec8d39098 | rerank | bge 重排 |
| `embedding-model` | 6a627606fff3f5aec8d3909c | embedding | bge 向量 |

- 模型条目**不含 baseUrl/apiKey 字段**——Sangfor provider 在服务端配置，外部拿不到裸模型密钥

### 5.2 可用的调用方式

唯一实测成功的推理通道：

```
POST https://XDR_HOST:1443/apex/fastgpt/api/v1/chat/completions
Headers: x-csrf-token / apisix-csrf-token（登录会话）+ Content-Type: application/json
Body: {"appId": "<FastGPT应用ID>", "messages":[{"role":"user","content":"..."}], "stream": true|false}
```

实测结果：
- appId=`6a88385ffe546c5f33a2c33c`（simple 应用"123"，chatNode 直连 omni-model）
- 非流式 200 OK，回复 `"1 + 1 equals **2**"` 且带 `reasoning_content` 思考链（qwen3 思考型输出特征）
- 流式 SSE 亦正常（delta.reasoning_content 逐字输出）
- 不带 appId 报 500 `"appId is empty"`；不带正确会话 cookie 则落到 SPA HTML 回退页

已知 FastGPT 应用 appId（15 个 app）：

| appId | 名称 | 类型 |
|---|---|---|
| 6a88385ffe546c5f33a2c33c | 123 | simple（最适合裸调 LLM） |
| 6a8821fafe546c5f33a2bdf9 | 1 | advanced |
| 6a883c0efe546c5f33a2c965 | 安全运营报告生成智能体 Copy | advanced |
| 6a6276073fa5afa27e156715 | 重保场景自然语言狩猎智能体 | advanced |
| 6a6276063fa5afa27e156704 | 热门漏洞排查智能体 | advanced |
| 6a6276063fa5afa27e1566f3 | 漏洞降噪智能体 | advanced |
| 6a6276063fa5afa27e1566e2 | 流量检测智能体 | advanced |
| 6a6276063fa5afa27e1566d1 | 安全通报调查智能体 | advanced |
| 6a6276063fa5afa27e1566c0 | 安全运营考核出题智能体 | advanced |
| 6a6276063fa5afa27e1566af | 安全运营报告生成智能体 | advanced |
| 698446d10be50fa01ccbd307 | 漏洞信息查询 | toolSet(MCP) |
| 698446d10be50fa01ccbd2fb | 检测大模型 | toolSet(MCP) |
| 1659a880846954e5dc1fe9ee | 自由数据查询 | toolSet(MCP) |
| 69815fa3b6acc6c4cd7ff2d3 | 运营大模型 | toolSet(MCP) |
| 698446d10be50fa01ccbd319 | 网络安全数据查询 | toolSet(MCP) |

### 5.3 结论（回答"能不能拿来自己跑"）

| 问题 | 答案 |
|---|---|
| 4090D 是给谁用的？ | 专供内置 qwen3-32b（omni-model）+ bge embedding/rerank 的 MaaS 推理 |
| 能 SSH 上去跑自己的东西吗？ | ❌ 不能。GPU 在 K8s 集群内部，无任何 SSH/裸算力入口 |
| "3并发"指什么？ | 3 个并发模型 API 调用，不是 3 个 SSH 会话 |
| 我能用它做什么？ | 通过 FastGPT chat/completions（带会话+appId）做问答/文本生成；或在 FastGPT 里编排自己的智能体间接使用 |
| 适合 OpenClaw 吗？ | 官方文档明确说不适用（性能/效果不够），OpenClaw 应接外部满血模型 |

---

## 六、OpenAPI 开放接口对接指南

来源：XDR 平台 `配置管理 → 系统设置 → 开放性` 下载的 `OpenAPIDocument_zh(2).zip`。

### 6.1 认证方案

- **AK/SK 认证**：Access Key / Security Key 计算 HMAC-SHA256 签名，url/host/params/body/header 全参与签名
- **联动码 authCode 认证**：作用等同 ak/sk，从 AES-CBC 加密的 authCode 解出 ak/sk（demo 中 key 固定），更适合分发
- **铁律：签名之后不能改 req 的任何内容**（参数/url/header 都不能动，不能打印成 curl 再拷贝执行），唯一操作是把签好名的 req 发出去；改参数必须重建 req 重新签名

### 6.2 联动码获取路径

`XDR 平台 → 配置管理 → 系统设置 → 开放性 → 联动码管理 → 新增`（配置该码的数据权限范围）

### 6.3 SDK 与使用流程

SDK 覆盖 go / java8 / java11 / python 四种（zip 内含签名实现与 test 用例）：

```
python -> python/authCodeDemo/test_aksk.py   （aksk_py3.py 为核心 Signature 实现）
go     -> go/authCodeDemo/main.go            （aksk/constants.go + v4.go）
java11 -> java/authCodeDemo11/src/test/java/JavaSignerTest.java
java8  -> java/authCodeDemo8/src/test/java/JavaSignerTest.java
```

使用步骤（readme.pdf）：
1. 登录 XDR 从 URL 取平台地址（host）
2. 到 联动码管理 页面获取联动码
3. 查《深信服XDR平台接口开放列表.html》挑选接口
4. 把 auth_code、host、url 填进程序
5. 按接口文档构造参数/header，选择请求方法
6. 运行查看返回

python 签名核心：HMAC-SHA256，Authorization 头格式 `algorithm=HMAC-SHA256, Access=%s, SignedHeaders=%s, Signature=%s`，另有 sdk-host / sign-date 等头；authCode 用固定 key AES-CBC 解密得 ak/sk（hex）。

### 6.4 开放接口清单（124 个，按分组归纳）

完整明细见 `_pdf_text/openapi_endpoints.json`（name/method/uri/note 四字段）。主要分组与代表接口：

| 分组 | 数量 | 代表接口 |
|---|---|---|
| 大屏/宏观大屏/资产大屏 | ~29 | `GET /api/xdr/v1/bigscreen/total/score`（评分）、`.../trends/incident`（事件趋势）、`.../branchlist`（资产组列表）、`POST .../asset/details`（资产详情） |
| 安全事件 | ~12 | `GET /api/xdr/v1/incidents/dealstatus/list`（处置状态）、`.../trends`、`POST .../:uuid/entities/{dns,ip,host,file,process}`（各类举证实体）、`POST .../gpt/isenabled`（**GPT 授权状态**） |
| 安全告警 | ~10 | `GET /api/xdr/v1/alerts/list`、`.../aggregation`（聚合通用API）、`.../ipinfosstats`（攻击源与受害资产）、`.../dealstatus`（批量处置） |
| 响应管理 | ~12 | 信任文件/封禁地址（新增网侧+端侧、解封、详情）/隔离主机（列表+解除）/病毒扫描（新增任务+状态检查） |
| 脆弱性 | ~13 | `GET /api/xdr/v1/vuls/risk/list`（漏洞弱密码）、`.../baseline/list`（基线）、聚合/趋势/等级分布系列 |
| 资产 | ~15 | `GET /api/xdr/v1/assets/total`、资产列表编辑/删除、ipsegmenttree、VPC、责任人/部门树、审核入库 |
| 安全日志 | 3 | 网络安全日志分页（最多翻 10w 页后需换条件）、数量、批量查询 |
| SOAR/工单 | ~9 | 剧本统计/执行历史/动作历史；工单列表/发起/聚合/数量 |
| 白名单 | 5 | 列表/新增/删除/修改/启停 |
| 巡检 | 2 | 发起巡检、最新集群巡检结果 |
| 其他 | 其余 | 打标信息、SIEM 数据源列表、风险主机列表/趋势、自定义事件/告警规则列表、封禁设备列表 |

> 注意：开放接口里**没有模型推理类接口**——LLM 只能走第五节的 FastGPT 内部通道。

---

## 七、DSP 安全告警日志外发规范

来源：`DataOpenDocument (1).zip`（PDF 规范 11 页 + TXT 含 10 条样例数据）。用于第三方平台接收 XDR/DSP 外发的安全告警日志。

### 7.1 公共字段结构

| 分类 | 关键字段 |
|---|---|
| 标准信息 | `uuId` 日志唯一 ID、`v` 数据版本（vx.y → x*100+y） |
| 租户信息 | `tenant` 租户 ID |
| 日志来源 | `logIds[]` 原始日志 ID |
| 主体(user) | `xUserUId` 统一平台用户ID、`xUserId` 单产品用户ID、`accountId`、`accountName` |
| 时间属性 | `firstTimestamp`/`lastTimestamp`/`occurTimestamp`（秒级） |
| 告警基础 | `name`、`description` |
| 源目的 | `srcIp[]`/`srcPort[]`、`srcIpCountry/Province/City`、`xffClientIp`（真实源IP，tag 0内网/1外网）、`dstIp[]`/`dstPort[]`、`direction`（0无/1内到外/2外到内/3内对内）、`protocol`(http/database…) |
| 等级 | `riskLevel` |
| 安全分类 | `threatClass` 一级、`threatType` 二级、`threatSubType` 三级 |
| 规则信息 | `alertRuleId`、`alertEngine[]`、`ruleIds[]` 关联安全日志 |
| 处置信息 | `dealStatus`：0待处理/20处置完成/90处置中/50忽略/70待确认/80已确认/100误报 |
| 分析信息 | `analysisInfo` JSON（引擎思考过程与结论，如 "## 标题：发现一封主题为…"） |
| 业务信息 | `dealMsg[]`、`threatDefine[]` 威胁定性 |
| 扩展信息 | `extensions` JSON |

### 7.2 举证字段（按客体类型平铺）

- **http 举证**：url、requestHead、responseHead、requestBody/responseBody（前 100 字节，优先解码后）、apiId、apiName、xAppId、xAppName
- **db 举证**：dbDataSourceId/Name、dbIds/dbType/dbNames、dbTableIds/Names、dbAffectRows、dbOprType(dml)/SubType(SELECT)、dbOprCmd、dbExecStatus(0未知/1未应答/2成功/3失败/4超时/5会话断开)、dbRespDataValues
- **dsp 数据安全举证**：dspReqDataLabelIds/dspRespDataLabelIds、dspReqDataValues（key∈uri/reqBody/cookie/setCookie/auth）、dspRespDataValues（respBody）、dspDetectObjectType
- **identity(UEBA) 举证**：uebaProof JSON——detectType(baseline/threshold/single)、uebaType(new首次/rarity稀有/count/distinct/sum/statistics/travel旅行不可达)、uebaObject(ip/device/location/account…)、baselineResult、abnormalInfo（触发异常的关键记录：设备/位置/账号/认证/会话/应用信息+learningTag 如"全局新终端"）

### 7.3 重要枚举

| 枚举 | 值 |
|---|---|
| dbType | MySQL、Oracle、SQLServer、Hive、Sybase、PostgreSQL、DB2、GreenPlum、DM 达梦、Kingbase 人大金仓、HighGo 瀚高、GaussDB、Vastbase、ShenTong 神通、Vertica |
| alertEngine | PVS Engine（被动漏洞扫描/特征规则）、UEBA Engine（用户实体行为分析/基线异常）、Alpha Engine（脆弱性规则检测/特征规则） |
| threatDefine | 0 可疑风险、100 误报、1000 真实风险、10000 未定性 |
| dspDetectObjectType | xUserId、xAppAccountId、srcIp、xffClientIp、apiId、xAppId、xDbAccountId、xDbAccountName、flatDatabaseId、flatTableId |

> 官方备注：实际外发字段比文档多，文档之外的字段可不关注。TXT 样例里还能看到大量流量侧字段（ssl*/ssh*/krb*/smtp*/dns*/smb* 等 http_log 原始日志平铺字段）。

---

## 八、NTA 测试数据集说明

文件：`数据集/测评中心基线样本nta.zip`（263MB，2337 个 pcap）

内容为测评中心的 NTA（网络流量分析）基线攻击样本，主要类别：

| 类别 | 示例文件 |
|---|---|
| 蚁剑（AntSword）webshell 全编码家族 | antsword_php_Base64_hunxiao / rot13 / rsa / aes_128_ecb / aes_256_cfb / extreme_escape / zilib_deflated / xxxxdog(asp) / selfBase64(aspx)、rot13+base64 编解码器组合 |
| 其他 webshell 工具 | Webacoo_php7.pcap |
| 未授权访问类 | 未授权访问1.pcap、未授权写webshell.pcap、confluence未授权.pcap |
| 攻击 JSON 流量样本 | 1628855*.json.pcap 系列（2000+个小样本） |

### 与平台的配合用法（比赛演示建议）

1. **STA 包回放**：登录 STA → 系统维护 → 包回放 → 导入 pcap/zip → 回放（不发物理网络）→ 到 XDR 看是否检出告警/事件 → 验证检出率
2. **开启 STA POC 一键模式**保证最全检测后再回放
3. 用蚁剑加密家族样本对比"传统引擎 vs 安全 GPT 检测大模型"的混淆对抗能力（对应 XDR 手册宣称的混淆还原能力）
4. 检出后在 XDR 做完整闭环演示：告警 → 安全GPT解读 → 一键遏制/SOAR 剧本 → 报告生成

---

## 九、自动化脚本与已产出数据文件

### 9.1 脚本清单（均在 D:\挑战杯物料\）

| 脚本 | 功能 |
|---|---|
| `xdr_login.py` | 最小化登录验证（RSA+验证码OCR） |
| `xdr_explore.py` / `xdr_navs.py` | 登录 + 拉取导航菜单（存 navs.json） |
| `xdr_findjs.py` / `xdr_ocjs.py` / `analyze_oc.py` | 下载分析前端 JS（bootstrap.js/openclaw_app.js/xdr_main.js/apex-inject.js） |
| `xdr_models.py` | 拉 FastGPT 模型列表 → fastgpt_models.json |
| `xdr_find_maas.py` | 探测 MaaS/OpenAI 兼容端点（证明只有 /apex/fastgpt/* 有效） |
| `xdr_find_endpoint.py` / `2` / `3` | 探测模型配置端点、应用详情、内部 K8s 服务引用 |
| `xdr_fastgpt.py` / `xdr_fastgpt_apps.py` | 拉 FastGPT 应用列表与详情 |
| `xdr_gpt.py` / `xdr_config.py` / `xdr_probe2.py` / `xdr_debug.py` / `xdr_openclaw.py` | 各类配置/OC 探测调试 |
| `xdr_chat_test.py` | **实测 qwen3-32b 聊天成功**的脚本（appId=123 应用） |
| `parse_openapi.py` | 从开放列表 HTML 提取 124 个 API → openapi_endpoints.json |

### 9.2 关键数据文件（D:\挑战杯物料\_pdf_text\）

| 文件 | 内容 |
|---|---|
| `openapi_endpoints.json` | 124 个开放 API（name/method/uri/note） |
| `fastgpt_models.json` | FastGPT 全量模型配置（3 个激活 Sangfor 模型） |
| `fastgpt_apps.json` | 15 个 FastGPT 应用列表 |
| `fastgpt_app_detail.json` / `fastgpt_app_123.json` / `fastgpt_app_1.json` | 应用编排详情（MCP 工具 schema、chatNode 配置） |
| `fastgpt_chat_123_ns.json` / `fastgpt_chat_123.txt` | qwen3-32b 实测响应（非流式/流式） |
| `navs.json` | XDR 完整导航菜单 |
| `oc_config_all.json` / `oc_init_config.json` | OpenClaw 配置（含内部 K8s 服务地址） |
| `1_XDR.txt` 等 4 个 txt | 四份 PDF 的提取文本 |
| `openapi_list.html/txt` | 开放接口列表页面存档 |
| `DataOpenDocument/`、`OpenAPIDocument/` | 两个解压后的官方文档目录 |

### 9.3 依赖

Python 侧：`requests`、`ddddocr`（验证码OCR）、`pycryptodome`（RSA/AES）、`pymupdf`（PDF 提取）。

---

## 十、比赛可用能力清单与建议

### 10.1 可以直接演示/使用的能力

✅ **平台侧**
- XDR 全功能控制台（事件/告警/脆弱性/资产/大屏/报表/SOAR/工单）
- 安全 GPT 告警解读、值守、辅助运营对话框
- 威胁模拟一键造数演示
- STA 包回放 + POC 模式 + NTA 数据集 = 完整攻防检测演示链
- FastGPT 七个内置智能体（报告生成/漏洞排查/降噪/考核出题/通报调查等）
- OpenClaw Agent + Skills + MCP + 知识库
- 内置 MCP 工具对外开放（自建平台接入 XDR 能力）

✅ **代码侧**
- 已打通的自动登录脚本（可作为一切自动化前置）
- 已实测的 qwen3-32b 调用通道（chat/completions + appId）
- AKSK/联动码签名 SDK（四语言），124 个开放 API 可程序化取数做大屏/联动

### 10.2 明确做不到的事

❌ SSH 进 GPU 裸机跑自己的模型/任务（无入口，纯 K8s 内部 MaaS）
❌ 拿到内置模型的 baseUrl/apiKey（服务端配置不下发）
❌ 通过 OpenAPI 做模型推理（开放列表无此类接口）
❌ OpenClaw 直接用内置 qwen3-32b（官方不建议，效果不足）

### 10.3 建议的比赛叙事主线

1. **检测**：STA 旁路探针 + NTA 样本包回放 → XDR 检出（POC 模式全开）
2. **研判**：安全 GPT 解读告警/事件（80% 覆盖）+ 深信服检测大模型的 0day/混淆对抗优势
3. **响应**：一键遏制 / SOAR 剧本自动闭环 / 工单流转
4. **AI 共创**：FastGPT 智能体自动出安全运营报告；OpenClaw 自然语言查数+日报 SKILL 固化；MCP 能力对外开放给第三方
5. **开放集成**：联动码 + AKSK 签名调 OpenAPI，自研大屏/机器人消费 124 个开放接口；DSP 日志规范对接下游 SIEM/大数据平台

---

*附：本文档基于以下一手材料整理——四份产品 PDF 用户手册、OpenAPI 接入 readme 与接口开放列表、DSP 安全告警日志规范、NTA 数据集清单，以及对 XDR/FastGPT 生产环境的实测探索记录。*
