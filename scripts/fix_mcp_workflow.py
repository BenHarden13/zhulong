"""
Build a PROPER deep workflow agent with working MCP tool integration.
Follows the exact pattern of the built-in 安全运营报告生成智能体:
  userGuide → workflowStart → LLM(工具路由) → tool(MCP alerts) → code(解析) → LLM(研判) → answerNode

Key fix: edges to/from tool nodes use 'selectedTools' handle, NOT 'source-right'/'target-left'.
"""
import sys, os, json, copy
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from zhulong.config import load_config
from zhulong.xdr.session import ConsoleSession

cfg = load_config()
s = ConsoleSession(cfg.xdr.base_url, cfg.xdr.username, cfg.xdr.password)
s.login()
B = cfg.xdr.base_url.rstrip("/")
h = s._h()
h["Content-Type"] = "application/json"

# Load the built-in agent to copy exact node structures
with open('logs/builtin_workflow_structure.json', 'r', encoding='utf-8') as f:
    builtin = json.load(f)

# Extract exact node templates from built-in agent
builtin_nodes = {n['nodeId']: n for n in builtin['nodes']}

# Get the alerts tool node template (exact copy from built-in)
alerts_tool_template = None
for n in builtin['nodes']:
    name = n.get('name', '')
    if 'alerts' in name.lower() and '安全告警' in name and '#2' not in name:
        alerts_tool_template = copy.deepcopy(n)
        break

# Get the LLM router node template
llm_router_template = copy.deepcopy(builtin_nodes.get('oLTl5QkOY9tsNwKf', {}))

# Get code node templates
code_json_check = copy.deepcopy(builtin_nodes.get('rQUd5ANKfTNaEscQ', {}))
code_param_split = copy.deepcopy(builtin_nodes.get('m4JY1XpknT9gFIKF', {}))

# Get userGuide and workflowStart templates
user_guide_template = copy.deepcopy(builtin_nodes.get('userGuide', {}))
workflow_start_template = copy.deepcopy(builtin_nodes.get('448745', {}))

# Get answerNode template - find a "指定回复" node
answer_template = None
for n in builtin['nodes']:
    if '指定回复' in n.get('name', '') or n.get('flowNodeType') == 'answerNode':
        answer_template = copy.deepcopy(n)
        break

print("Templates loaded:")
print(f"  alerts_tool: {alerts_tool_template.get('nodeId')}")
print(f"  llm_router: {llm_router_template.get('nodeId')}")
print(f"  code_json_check: {code_json_check.get('nodeId')}")
print(f"  code_param_split: {code_param_split.get('nodeId')}")
print(f"  user_guide: {user_guide_template.get('nodeId')}")
print(f"  workflow_start: {workflow_start_template.get('nodeId')}")
print(f"  answer: {answer_template.get('nodeId') if answer_template else 'NOT FOUND'}")

# Now build our new workflow nodes
# We'll create a streamlined version:
# 1. userGuide
# 2. workflowStart
# 3. LLM router (生成工具参数) - uses systemPrompt to generate alerts query params
# 4. tool (MCP alerts) - connected via selectedTools handle
# 5. code (解析MCP返回数据)
# 6. LLM (告警研判分析) - analyzes the parsed data
# 7. answerNode (输出报告)

new_nodes = []

# 1. userGuide
ug = copy.deepcopy(user_guide_template)
ug['nodeId'] = 'userGuide'
# Update welcome text
for inp in ug.get('inputs', []):
    if inp.get('key') == 'welcomeText':
        inp['value'] = '您好，我是烛龙·XDR安全告警研判官。\n\n我可以自动查询XDR平台的安全告警数据并进行专业研判分析。\n\n请输入您的查询需求，例如：\n- 查询最近7天的安全告警\n- 查询高危告警\n- 查询特定IP的告警'
ug['position'] = {'x': 0, 'y': 0}
new_nodes.append(ug)

# 2. workflowStart
ws = copy.deepcopy(workflow_start_template)
ws['nodeId'] = 'workflowStart'
ws['position'] = {'x': 300, 'y': 0}
new_nodes.append(ws)

# 3. LLM router - generates tool parameters from user query
router = copy.deepcopy(llm_router_template)
router['nodeId'] = 'alertRouter01'
router['name'] = '告警查询参数生成'
router['position'] = {'x': 600, 'y': 0}
# Update systemPrompt for alerts-only routing
for inp in router.get('inputs', []):
    if inp.get('key') == 'systemPrompt':
        inp['value'] = """你是一个工具路由引擎，任务是根据用户问题精确生成告警查询工具的调用参数。

你必须执行以下步骤：
1. 分析用户问题，生成 alerts_安全告警相关的查询和统计 工具的调用参数。
2. 根据用户提到的时间范围，生成 start_time 和 end_time 参数（格式: %Y-%m-%d %H:%M:%S）。

**输出格式**：
仅输出一个合法的 JSON 对象：
{
  "alerts_安全告警相关的查询和统计": {
    "params": {
      "start_time": "2025-01-01 00:00:00",
      "end_time": "2025-01-08 00:00:00"
    }
  }
}

规则：
1. 默认查询最近7天的告警。
2. 如果用户提到"最近N天"，则计算对应时间范围。
3. 严禁输出任何解释、理由或额外文本。
"""
    if inp.get('key') == 'model':
        inp['value'] = 'omni-model'
    if inp.get('key') == 'temperature':
        inp['value'] = 0
    if inp.get('key') == 'userChatInput':
        inp['value'] = '用户提问：{{$workflowStart.userChatInput$}}'
    if inp.get('key') == 'history':
        inp['value'] = 0
    if inp.get('key') == 'fileUrlList':
        inp['value'] = []
new_nodes.append(router)

# 4. MCP alerts tool - exact copy from built-in, connected via selectedTools
tool = copy.deepcopy(alerts_tool_template)
tool['nodeId'] = 'alertsTool01'
tool['position'] = {'x': 950, 'y': 0}
# Clear the params value so it receives from the router
for inp in tool.get('inputs', []):
    if inp.get('key') == 'params':
        inp['value'] = ''
new_nodes.append(tool)

# 5. Code node to parse MCP response
code_parse = {
    "nodeId": "codeParse01",
    "name": "告警数据解析",
    "intro": "解析MCP工具返回的告警数据，提取关键字段",
    "avatar": "core/workflow/template/code",
    "flowNodeType": "code",
    "showStatus": True,
    "position": {"x": 1300, "y": 0},
    "version": "481",
    "inputs": [
        {
            "key": "system_addInputParam",
            "valueType": "dynamic",
            "renderTypeList": ["addInputParam"],
            "value": [
                {
                    "key": "rawResponse",
                    "label": "MCP返回数据",
                    "valueType": "any",
                    "renderTypeList": ["reference"]
                }
            ]
        },
        {
            "key": "codeType",
            "valueType": "string",
            "renderTypeList": ["input"],
            "value": "py"
        },
        {
            "key": "code",
            "valueType": "string",
            "renderTypeList": ["textarea", "codeEditor"],
            "value": """import json

def main(rawResponse):
    # rawResponse is the MCP tool output
    if not rawResponse:
        return {"error": "No data from MCP tool", "summary": "", "alerts": []}
    
    try:
        if isinstance(rawResponse, str):
            data = json.loads(rawResponse)
        else:
            data = rawResponse
        
        # Try to extract alert data
        alerts = []
        if isinstance(data, dict):
            if 'data' in data:
                data = data['data']
            if 'list' in data:
                alerts = data['list']
            elif 'alerts' in data:
                alerts = data['alerts']
            elif isinstance(data, list):
                alerts = data
        elif isinstance(data, list):
            alerts = data
        
        # Build summary
        total = len(alerts)
        high_risk = sum(1 for a in alerts if str(a.get('severity', a.get('risk_level', ''))).startswith('4') or '高' in str(a.get('severity', '')))
        
        summary = f"查询到{total}条告警，其中高危{high_risk}条。"
        
        # Format alerts for LLM
        alert_list = []
        for a in alerts[:20]:
            alert_list.append({
                'name': a.get('name', a.get('alertName', '?')),
                'src_ip': a.get('src_ip', a.get('srcIp', '?')),
                'dst_ip': a.get('dst_ip', a.get('dstIp', '?')),
                'severity': a.get('severity', a.get('risk_level', '?')),
                'time': a.get('occur_time', a.get('alertTime', '?')),
            })
        
        return {
            "error": "",
            "summary": summary,
            "alerts": json.dumps(alert_list, ensure_ascii=False),
            "total": total
        }
    except Exception as e:
        return {"error": str(e), "summary": f"解析失败: {e}", "alerts": "[]", "total": 0}
"""
        }
    ],
    "outputs": [
        {"key": "system_rawResponse", "valueType": "object", "label": "raw response"},
        {"key": "error", "valueType": "string", "label": "error"},
        {"key": "system_addOutputParam", "valueType": "dynamic", "renderTypeList": ["addOutputParam"],
         "value": [
             {"key": "summary", "label": "告警摘要", "valueType": "string"},
             {"key": "alerts", "label": "告警列表", "valueType": "string"},
             {"key": "total", "label": "告警总数", "valueType": "number"}
         ]}
    ],
    "isFolded": False
}

# Fix the code input to reference the tool output
code_parse['inputs'][0]['value'] = [{"key": "rawResponse", "label": "MCP返回数据", "valueType": "any", "renderTypeList": ["reference"]}]
# Add reference to alertsTool01.system_rawResponse
code_parse['inputs'].append({
    "key": "rawResponse",
    "valueType": "any",
    "renderTypeList": ["reference"],
    "value": ["alertsTool01", "system_rawResponse"]
})

new_nodes.append(code_parse)

# 6. LLM analysis node
analysis = copy.deepcopy(llm_router_template)
analysis['nodeId'] = 'alertAnalysis01'
analysis['name'] = '告警研判分析'
analysis['position'] = {'x': 1650, 'y': 0}
for inp in analysis.get('inputs', []):
    if inp.get('key') == 'systemPrompt':
        inp['value'] = """你是烛龙安全告警研判官，基于深信服AI安全平台的运营大模型。

你的任务是对XDR平台查询到的安全告警数据进行专业研判分析。

## 分析框架
1. **告警概览**：告警总数、高危数量、攻击类型分布
2. **关键告警分析**：对高危告警进行深入分析
   - 攻击类型识别（RCE/SQL注入/XSS/命令注入等）
   - ATT&CK技战术关联（T1190利用漏洞、T1059命令执行等）
   - 风险等级评估（高/中/低）
3. **受影响资产**：列出受影响的IP和资产
4. **处置建议**：针对性的处置措施
   - 立即阻断攻击源IP
   - 修复相关漏洞
   - 加固安全配置

## 输出格式
输出Markdown格式的安全告警研判报告。
"""
    if inp.get('key') == 'model':
        inp['value'] = 'omni-model'
    if inp.get('key') == 'temperature':
        inp['value'] = 0.3
    if inp.get('key') == 'userChatInput':
        inp['value'] = """用户查询：{{$workflowStart.userChatInput$}}

告警摘要：{{$codeParse01.summary$}}

告警数据：
{{$codeParse01.alerts$}}"""
    if inp.get('key') == 'history':
        inp['value'] = 0
    if inp.get('key') == 'fileUrlList':
        inp['value'] = []
    if inp.get('key') == 'isResponseAnswerText':
        inp['value'] = True
new_nodes.append(analysis)

# 7. answerNode
answer = {
    "nodeId": "answerNode01",
    "name": "研判报告输出",
    "intro": "输出告警研判报告",
    "avatar": "core/workflow/template/answerNode",
    "flowNodeType": "answerNode",
    "showStatus": True,
    "position": {"x": 2000, "y": 0},
    "version": "481",
    "inputs": [
        {
            "key": "text",
            "label": "输出内容",
            "valueType": "string",
            "renderTypeList": ["textarea", "reference"],
            "value": ["alertAnalysis01", "answerText"]
        }
    ],
    "outputs": [],
    "isFolded": False
}
new_nodes.append(answer)

# Build edges - KEY FIX: tool nodes use 'selectedTools' handle!
edges = [
    # workflowStart → router (standard handle)
    {
        "source": "workflowStart",
        "target": "alertRouter01",
        "sourceHandle": "workflowStart-source-right",
        "targetHandle": "alertRouter01-target-left"
    },
    # router → tool (selectedTools handle!)
    {
        "source": "alertRouter01",
        "target": "alertsTool01",
        "sourceHandle": "selectedTools",
        "targetHandle": "selectedTools"
    },
    # tool → code parse (standard handle)
    {
        "source": "alertsTool01",
        "target": "codeParse01",
        "sourceHandle": "alertsTool01-source-right",
        "targetHandle": "codeParse01-target-left"
    },
    # code parse → analysis (standard handle)
    {
        "source": "codeParse01",
        "target": "alertAnalysis01",
        "sourceHandle": "codeParse01-source-right",
        "targetHandle": "alertAnalysis01-target-left"
    },
    # analysis → answer (standard handle)
    {
        "source": "alertAnalysis01",
        "target": "answerNode01",
        "sourceHandle": "alertAnalysis01-source-right",
        "targetHandle": "answerNode01-target-left"
    }
]

# Update the existing MCP tool agent
APP_ID = "6a8af356fe546c5f33a363f2"

print(f"\n=== Updating agent {APP_ID} ===")
print(f"Nodes: {len(new_nodes)}")
print(f"Edges: {len(edges)}")
print(f"\nNode list:")
for n in new_nodes:
    print(f"  - {n['nodeId']} ({n.get('flowNodeType','?')}) {n.get('name','?')[:30]}")
print(f"\nEdge list:")
for e in edges:
    print(f"  {e['source']}({e['sourceHandle']}) → {e['target']}({e['targetHandle']})")

# Update via PUT with nodes key
resp = s.sess.put(
    B + f"/apex/fastgpt/api/core/app/update?appId={APP_ID}",
    headers=h, verify=False, timeout=60,
    json={
        "nodes": new_nodes,
        "edges": edges,
        "name": "烛龙·XDR安全告警研判官(MCP工具版)",
        "intro": "接入平台内置MCP工具(alerts_安全告警查询)，通过LLM路由自动生成查询参数，查询XDR告警数据后由运营大模型研判分析。7节点深度工作流。",
        "type": "advanced"
    }
)

print(f"\nUpdate response: {resp.status_code}")
try:
    result = resp.json()
    print(f"Result: {json.dumps(result, ensure_ascii=False)[:300]}")
except:
    print(f"Response text: {resp.text[:300]}")

# Verify
resp2 = s.sess.get(B + f"/apex/fastgpt/api/core/app/detail?appId={APP_ID}", headers=h, verify=False, timeout=30)
data2 = resp2.json().get("data", {})
nodes2 = data2.get("modules", []) or data2.get("nodes", [])
edges2 = data2.get("edges", [])
print(f"\nVerification:")
print(f"  Name: {data2.get('name','?')}")
print(f"  Nodes: {len(nodes2)}")
print(f"  Edges: {len(edges2)}")
for n in nodes2:
    print(f"    {n.get('nodeId','?')} ({n.get('flowNodeType','?')}) {n.get('name','?')[:30]}")
for e in edges2:
    print(f"    {e.get('source','?')}({e.get('sourceHandle','?')}) → {e.get('target','?')}({e.get('targetHandle','?')})")
