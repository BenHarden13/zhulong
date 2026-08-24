import sys, os, json, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from zhulong.config import load_config
from zhulong.xdr.session import ConsoleSession

cfg = load_config()
s = ConsoleSession(cfg.xdr.base_url, cfg.xdr.username, cfg.xdr.password)
s.login()
B = cfg.xdr.base_url.rstrip("/")
h = s._h()
h["Content-Type"] = "application/json"

APP_ID = "6a8aeeacfe546c5f33a35f9d"
DONE = "[DONE]"

# Get current structure first
r = s.sess.get(B + "/apex/fastgpt/api/core/app/detail", headers=h, verify=False, timeout=10,
               params={"appId": APP_ID})
data = r.json().get("data", {})
modules = data.get("modules", [])
edges = data.get("edges", [])
print("Current: modules=", len(modules), "edges=", len(edges))
for m in modules:
    print("  ", m.get("flowNodeType"), m.get("nodeId"), m.get("name"))

ZHL = "你是烛龙·安全告警研判官，一位顶尖的网络安全分析专家。你具备以下能力：\n\n1. **告警研判**：对XDR平台输出的告警数据进行深度分析，识别真实威胁，剔除误报\n2. **攻击链分析**：从单条告警关联到完整攻击链，判断攻击是否成功\n3. **处置建议**：给出可落地、可执行的安全处置操作\n\n## 分析框架：\n### 1. 告警概览\n- 告警总数、风险等级分布\n- 攻击类型分类统计\n\n### 2. 关键告警分析\n- 高风险告警详情\n- 攻击成功判定依据\n- 关联ATT&CK技战术\n\n### 3. 误报识别\n- 列出可能的误报及理由\n- 置信度评估\n\n### 4. 处置建议\n- 紧急处置（封禁IP、隔离主机）\n- 长期建议（加固策略、监控规则）\n\n## 注意：\n- 严格基于数据事实分析\n- 用中文输出Markdown格式报告\n- 保持专业、简洁"

# Find existing userGuide, workflowStart, chatNode
userGuide = None
workflowStart = None
chatNode = None
for m in modules:
    ft = m.get("flowNodeType")
    if ft == "userGuide":
        userGuide = m
    elif ft == "workflowStart":
        workflowStart = m
    elif ft == "chatNode":
        chatNode = m

# Build new nodes - KEEP userGuide and workflowStart, UPDATE chatNode, ADD answerNode, REMOVE appModule
nodes = []

if userGuide:
    for inp in userGuide.get("inputs", []):
        if inp.get("key") == "welcomeText":
            inp["value"] = "您好，我是烛龙·安全告警研判官。请输入您要分析的XDR告警数据或安全问题。"
    nodes.append(userGuide)

if workflowStart:
    nodes.append(workflowStart)

if chatNode:
    for inp in chatNode.get("inputs", []):
        if inp.get("key") == "systemPrompt":
            inp["value"] = ZHL
        if inp.get("key") == "temperature":
            inp["value"] = 0.3
    nodes.append(chatNode)

# Add answerNode
answerNode = {
    "nodeId": "zhulongAnswer01",
    "name": "指定回复",
    "intro": "common:core.module.output.answer",
    "avatar": "core/workflow/template/answerNode",
    "flowNodeType": "answerNode",
    "position": {"x": 1400, "y": -570},
    "version": "481",
    "inputs": [
        {
            "key": "text",
            "renderTypeList": ["textarea", "reference"],
            "valueType": "string",
            "label": "common:core.module.input.label.Response content",
            "description": "",
            "placeholder": "common:core.module.input.description.Response content",
            "required": True,
            "toolDescription": "core.module.input.description.Response content",
            "value": ["dLTATTKgcuMUGrgK", "answerText"],
            "debugLabel": ""
        }
    ],
    "outputs": [],
    "isFolded": False,
    "catchError": False
}
nodes.append(answerNode)

# Edges: workflowStart -> chatNode -> answerNode
new_edges = [
    {"source": "448745", "target": "dLTATTKgcuMUGrgK", "sourceHandle": "448745-source-right", "targetHandle": "dLTATTKgcuMUGrgK-target-left"},
    {"source": "dLTATTKgcuMUGrgK", "target": "zhulongAnswer01", "sourceHandle": "dLTATTKgcuMUGrgK-source-right", "targetHandle": "zhulongAnswer01-target-left"}
]

print("\n=== Update with 'nodes' key (PUT) ===")
print("nodes:", len(nodes), "edges:", len(new_edges))
for n in nodes:
    print("  ", n.get("flowNodeType"), n.get("nodeId"))

r = s.sess.put(B + "/apex/fastgpt/api/core/app/update", headers=h, verify=False, timeout=30,
               params={"appId": APP_ID},
               json={"nodes": nodes, "edges": new_edges, "name": "烛龙·安全告警研判官(工作流版)", "intro": "基于深信服AI安全平台，通过低代码编排引擎开发的告警研判智能体。接入平台内置运营大模型，对XDR告警数据进行深度分析。"})
print("HTTP", r.status_code)
try:
    j = r.json()
    print("code:", j.get("code"), "msg:", j.get("message", ""))
except:
    print("body:", r.text[:200])

# Verify
r = s.sess.get(B + "/apex/fastgpt/api/core/app/detail", headers=h, verify=False, timeout=10,
               params={"appId": APP_ID})
data = r.json().get("data", {})
modules2 = data.get("modules", [])
edges2 = data.get("edges", [])
print("\nAfter update: modules=", len(modules2), "edges=", len(edges2))
for m in modules2:
    ft = m.get("flowNodeType")
    nid = m.get("nodeId")
    nm = m.get("name", "")
    print("  ", ft, nid, nm)
    if ft == "chatNode":
        for inp in m.get("inputs", []):
            if inp.get("key") == "systemPrompt":
                v = inp.get("value", "")
                if "烛龙" in v:
                    print("    [OK] systemPrompt has ZHL")
                else:
                    print("    [FAIL] systemPrompt:", v[:60])
    if ft == "answerNode":
        print("    [NEW] answerNode found!")
for e in edges2:
    print("  edge:", e.get("source"), "->", e.get("target"))

has_appModule = any(m.get("flowNodeType") == "appModule" for m in modules2)
print("\nappModule removed:", not has_appModule)

# Test
print("\n=== Test cleaned-up agent ===")
r = s.sess.post(B + "/apex/fastgpt/api/v1/chat/completions", headers=h, verify=False, timeout=120,
                json={
                    "appId": APP_ID,
                    "stream": True,
                    "detail": True,
                    "messages": [{"role": "user", "content": "检测到来自192.168.1.100的SQL注入攻击，目标10.0.0.5:8080，请分析"}],
                }, stream=True)
print("HTTP", r.status_code)
content_parts = []
start = time.time()
flow_nodes = []
for line in r.iter_lines():
    if not line:
        continue
    if isinstance(line, bytes):
        line = line.decode("utf-8", errors="replace")
    if line.startswith("event:"):
        etype = line.split(":", 1)[1].strip()
        now = time.time() - start
        if etype not in ("answer",):
            print("  [%.1fs] event: %s" % (now, etype))
    elif line.startswith("data:"):
        payload = line[5:].strip()
        if payload == DONE or payload == "":
            continue
        try:
            data = json.loads(payload)
            if isinstance(data, list):
                for node in data:
                    ntype = node.get("moduleType", "?")
                    nname = node.get("moduleName", "?")
                    rtime = node.get("runningTime", 0)
                    flow_nodes.append((ntype, nname, rtime))
                    print("  [flowNode]", ntype, "/", nname, "(" + str(rtime) + "ms)")
            elif "choices" in data:
                choice = (data.get("choices") or [{}])[0]
                delta = choice.get("delta", {})
                if delta.get("content"):
                    content_parts.append(delta["content"])
        except:
            pass
elapsed = time.time() - start
content = "".join(content_parts)
print("耗时: %.1fs, content: %d chars" % (elapsed, len(content)))
if content:
    print("\n回复:")
    print(content[:3000])
