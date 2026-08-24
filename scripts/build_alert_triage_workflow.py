"""
Build the REAL alert triage deep workflow using prompts from JSON file.
Transform the hunt agent's 3 chatNodes into an alert triage pipeline.
Then copy-modify-copy to publish.
"""
import sys, os, json, time, copy
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from zhulong.config import load_config
from zhulong.xdr.session import ConsoleSession

cfg = load_config()
s = ConsoleSession(cfg.xdr.base_url, cfg.xdr.username, cfg.xdr.password)
s.login()
B = cfg.xdr.base_url.rstrip("/")
h = s._h()
h["Content-Type"] = "application/json"

# Load prompts
with open('scripts/alert_triage_prompts.json', 'r', encoding='utf-8') as f:
    prompts = json.load(f)

# Load hunt agent structure
with open('logs/hunt_agent_structure.json', 'r', encoding='utf-8') as f:
    hunt = json.load(f)
nodes = copy.deepcopy(hunt['nodes'])
edges = copy.deepcopy(hunt['edges'])

# Modify each node
for n in nodes:
    nid = n.get('nodeId', '')
    
    if nid == 'cDXMaGzJtC03gov8':
        # Node 1: 字段提取 -> 告警意图识别
        n['name'] = '告警意图识别'
        for inp in n.get('inputs', []):
            k = inp.get('key', '')
            if k == 'systemPrompt':
                inp['value'] = prompts['node1_prompt']
            elif k == 'userChatInput':
                inp['value'] = ["448745", "userChatInput"]
            elif k == 'model':
                inp['value'] = 'omni-model'
    
    elif nid == 'lWkrksZTNtUNm4td':
        # Node 2: SPL条件生成 -> 告警研判分析
        n['name'] = '告警研判分析'
        for inp in n.get('inputs', []):
            k = inp.get('key', '')
            if k == 'systemPrompt':
                inp['value'] = prompts['node2_prompt']
            elif k == 'userChatInput':
                inp['value'] = prompts['user_input_node2']
            elif k == 'model':
                inp['value'] = 'omni-model'
    
    elif nid == 'jxgwHvIc5PmgIK5B':
        # Node 3: 匹配符支持性校验 -> 研判报告生成
        n['name'] = '研判报告生成'
        for inp in n.get('inputs', []):
            k = inp.get('key', '')
            if k == 'systemPrompt':
                inp['value'] = prompts['node3_prompt']
            elif k == 'userChatInput':
                inp['value'] = prompts['user_input_node3']
            elif k == 'model':
                inp['value'] = 'omni-model'
    
    elif nid == 'z1IKYX05kT0Zsiqf':
        # answerNode: output node 3's result
        n['name'] = '研判报告输出'
        for inp in n.get('inputs', []):
            if inp.get('key') == 'text':
                inp['value'] = prompts['answer_text']
    
    elif nid == 'userGuide':
        for inp in n.get('inputs', []):
            if inp.get('key') == 'welcomeText':
                inp['value'] = prompts['welcome_text']

# Step 1: Update the first copy
FIRST_COPY = "6a8be5b0fe546c5f33a37bda"
print("Step 1: Update first copy with alert triage workflow")
r1 = s.sess.put(B + f"/apex/fastgpt/api/core/app/update?appId={FIRST_COPY}", headers=h, verify=False, timeout=60,
    json={"nodes": nodes, "edges": edges, "name": "烛龙·XDR安全告警研判官(深度工作流)", "type": "advanced"})
print(f"  Status: {r1.status_code}")

# Verify
time.sleep(1)
r2 = s.sess.get(B + f"/apex/fastgpt/api/core/app/detail?appId={FIRST_COPY}", headers=h, verify=False, timeout=30)
d2 = r2.json().get("data", {})
nodes2 = d2.get("modules", []) or d2.get("nodes", [])
print(f"  Nodes: {len(nodes2)}")
for n in nodes2:
    print(f"    {n.get('nodeId','?')} ({n.get('flowNodeType','?')}) {n.get('name','?')[:40]}")

# Step 2: Copy the modified agent (second copy = publish)
print("\nStep 2: Copy modified agent (publish via copy)")
r3 = s.sess.post(B + "/apex/fastgpt/api/core/app/copy", headers=h, verify=False, timeout=30,
    json={"appId": FIRST_COPY})
d3 = r3.json()
NEW_APP = d3.get("data", {}).get("appId", "") if isinstance(d3.get("data"), dict) else d3.get("data", "")
print(f"  New app ID: {NEW_APP}")

time.sleep(3)

# Step 3: Verify the second copy has modified nodes
print("\nStep 3: Verify second copy")
r4 = s.sess.get(B + f"/apex/fastgpt/api/core/app/detail?appId={NEW_APP}", headers=h, verify=False, timeout=30)
d4 = r4.json().get("data", {})
nodes4 = d4.get("modules", []) or d4.get("nodes", [])
print(f"  Name: {d4.get('name')}")
print(f"  Nodes: {len(nodes4)}")
for n in nodes4:
    name = n.get('name', '?')
    nid = n.get('nodeId', '?')
    print(f"    {nid} {name[:40]}")
    # Verify prompts are modified
    if nid == 'cDXMaGzJtC03gov8':
        for inp in n.get('inputs', []):
            if inp.get('key') == 'systemPrompt':
                val = inp.get('value', '')
                print(f"      prompt starts: {val[:50]}...")

# Step 4: Rename
r5 = s.sess.put(B + f"/apex/fastgpt/api/core/app/update?appId={NEW_APP}", headers=h, verify=False, timeout=30,
    json={"name": "烛龙·XDR安全告警研判官(深度工作流)", "intro": "三阶段深度工作流：意图识别-研判分析-报告生成。基于重保狩猎智能体工作流架构定制。"})
print(f"\n  Rename: {r5.status_code}")

# Step 5: Test the published workflow
print("\nStep 5: Test chat")
r6 = s.sess.post(B + "/apex/fastgpt/api/v1/chat/completions", headers=h, verify=False, timeout=120,
    json={"appId": NEW_APP, "stream": False, "detail": True,
          "messages": [{"role": "user", "content": "查询最近7天的安全告警，重点关注高危告警"}]})
print(f"  Status: {r6.status_code}")
try:
    d6 = r6.json()
    rd = d6.get("responseData", [])
    print(f"  ResponseData: {len(rd)} entries")
    for i, entry in enumerate(rd):
        print(f"    [{i}] {entry.get('moduleName','?')} ({entry.get('nodeId','?')}) time={entry.get('runningTime','?')}ms")
    
    choices = d6.get("choices", [])
    if choices:
        msg = choices[0].get("message", {})
        content = msg.get("content", "")
        if isinstance(content, list):
            text_parts = [p.get("text", {}).get("content", "") for p in content if isinstance(p, dict) and p.get("type") == "text"]
            content = "".join(text_parts)
        print(f"\n  Answer ({len(str(content))} chars):")
        print(str(content)[:2000])
except Exception as e:
    print(f"  Error: {e}")
    print(f"  Text: {r6.text[:500]}")

# Save ID
with open('agents/fastgpt/app_ids.json', 'r', encoding='utf-8') as f:
    ids = json.load(f)
ids['deep_workflow_final'] = NEW_APP
with open('agents/fastgpt/app_ids.json', 'w', encoding='utf-8') as f:
    json.dump(ids, f, ensure_ascii=False, indent=2)
print(f"\n  Saved: {NEW_APP}")
