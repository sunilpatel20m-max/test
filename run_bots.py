import json
import time
import os
import threading
from spam import start_glory_thread

def test_start_bots(limit=3, region='IND'):
    acc_file = f"account_{region.lower()}.json"
    if not os.path.exists(acc_file):
        print(f"Error: {acc_file} not found")
        return
        
    with open(acc_file, "r") as f:
        accounts = json.load(f)
        
    started = 0
    print(f"[RunBots] Starting {limit} bots for {region}...", flush=True)
    threads = []
    for acc in accounts:
        if started >= limit: break
        uid = acc.get("uid")
        password = acc.get("password")
        if uid and password:
            print(f"[RunBots] Starting bot {uid}...", flush=True)
            t = start_glory_thread(uid, password, region)
            threads.append(t)
            started += 1
            time.sleep(1)
            
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("Stopping...")

if __name__ == "__main__":
    test_start_bots()
