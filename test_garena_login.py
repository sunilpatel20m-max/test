import asyncio
import aiohttp
import json
import os
import sys

# Add extracted2 to path for Ua import if needed, or just copy it
async def Ua():
    return "GarenaMSDK/5.5.2P3(ASUS_Z01QD;Android 9;en-US;IND;)"

async def GeNeRaTeAccEss(uid, password):
    url = "https://100067.connect.garena.com/oauth/guest/token/grant"
    
    # Standard headers from levelup.py
    headers = {
        "Host": "100067.connect.garena.com",
        "User-Agent": await Ua(),
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept-Encoding": "gzip, deflate, br",
        "Connection": "close"
    }
    
    data = {
        "uid": uid,
        "password": password,
        "response_type": "token",
        "client_type": "2",
        "client_secret": "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3",
        "client_id": "100067"
    }
    
    async with aiohttp.ClientSession() as session:
        async with session.post(url, headers=headers, data=data, ssl=False) as response:
            print(f"[*] Garena Response Status: {response.status}")
            if response.status != 200:
                print(f"[-] Error Body: {await response.text()}")
                return None, None
            
            res_json = await response.json()
            open_id = res_json.get("open_id")
            access_token = res_json.get("access_token")
            return open_id, access_token

async def main():
    # Load first bot
    with open('account_ind.json', 'r') as f:
        bot = json.load(f)[0]
    
    print(f"[*] Attempting Garena Login for {bot['uid']}...")
    open_id, token = await GeNeRaTeAccEss(bot['uid'], bot['password'])
    
    if open_id and token:
        print(f"[+] SUCCESS!")
        print(f"    OpenID: {open_id}")
        print(f"    Token: {token[:20]}...")
    else:
        print("[-] Garena login failed.")

if __name__ == "__main__":
    asyncio.run(main())
