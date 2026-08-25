"""Extract the full device info from alert data to use for block IP."""
import json

with open("logs/real_alerts_live.json", "r", encoding="utf-8") as f:
    alerts = json.load(f)

for i, alert in enumerate(alerts[:3]):
    print(f"\n=== Alert {i+1}: {alert.get('name', {}).get('originalValue', '?')[:50]} ===")
    
    # Extract devices field
    devices = alert.get("devices", {})
    if isinstance(devices, dict) and "data" in devices:
        dev_list = devices["data"]
        if isinstance(dev_list, list):
            for d in dev_list:
                if isinstance(d, dict) and "originalValue" in d:
                    dev = d["originalValue"]
                    print(f"  Device: {json.dumps(dev, ensure_ascii=False, indent=2)}")
    
    # Also get devUId
    dev_uid = alert.get("devUId", {})
    if isinstance(dev_uid, dict) and "data" in dev_uid:
        for d in dev_uid["data"]:
            print(f"  devUId: {d.get('originalValue', '?')}")
    
    # platformHostBranchId
    phbi = alert.get("platformHostBranchId", {})
    if isinstance(phbi, dict):
        print(f"  platformHostBranchId: {phbi.get('originalValue', '?')}")
