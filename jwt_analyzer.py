import json
import base64

def decode_jwt(token):
    try:
        parts = token.split('.')
        if len(parts) < 2: return None
        payload = parts[1]
        # Pad payload for base64
        padded = payload + '=' * (-len(payload) % 4)
        return json.loads(base64.b64decode(padded))
    except:
        return None

with open('token_ind.json', 'r') as f:
    tokens = json.load(f)

print(f"{'UID':<12} | {'Nickname':<15} | {'AccID':<15} | {'EmuScore':<8} | {'ClientV':<10}")
print("-" * 70)

for t in tokens:
    payload = decode_jwt(t['token'])
    if payload:
        uid = t['uid']
        # Remove non-ascii characters from nickname for console safety
        nick = payload.get('nickname', 'N/A').encode('ascii', 'ignore').decode('ascii')
        acc_id = payload.get('account_id', 'N/A')
        emu_score = payload.get('emulator_score', 'N/A')
        client_v = payload.get('client_version', 'N/A')
        is_emu = payload.get('is_emulator', 'N/A')
        print(f"{uid:<12} | {nick:<15} | {acc_id:<15} | {emu_score:<8} | {is_emu:<8}")
