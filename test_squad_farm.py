import json
import time
import os
import threading
from spam import start_glory_thread

def test_squad_farm(limit=4, region='IND'):
    acc_file = f"account_{region.lower()}.json"
    if not os.path.exists(acc_file):
        print(f"Error: {acc_file} not found")
        return
        
    with open(acc_file, "r", encoding="utf-8") as f:
        accounts = json.load(f)
        
    if len(accounts) < limit:
        print(f"Error: Need at least {limit} accounts")
        return

    leader = accounts[0]
    members = accounts[1:limit]
    member_acc_ids = [m["account_id"] for m in members]
    
    print(f"[TestSquad] Launching SQUAD test (Leader + {limit-1} Members)", flush=True)
    
    # 1. Start Leader
    print(f"[TestSquad] Starting Leader {leader['uid']}...", flush=True)
    start_glory_thread(leader["uid"], leader["password"], region, True, member_acc_ids)
    time.sleep(2)
    
    # 2. Start Members
    for m in members:
        print(f"[TestSquad] Starting Member {m['uid']}...", flush=True)
        start_glory_thread(m["uid"], m["password"], region, False, [])
        time.sleep(1)
            
    print("[TestSquad] All threads started. Monitoring logs...", flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("Stopping...")

if __name__ == "__main__":
    test_squad_farm()
