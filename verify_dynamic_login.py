import socket
import struct
import time
import json
import os
import sys
import asyncio
import aiohttp
import ssl
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

# Add extracted2 to path
sys.path.append(os.path.join(os.getcwd(), 'extracted2'))
sys.path.append(os.path.join(os.getcwd(), 'extracted2', 'Pb2'))

import MajoRLoGinrEq_pb2
import MajorLoginRes_pb2
import PorTs_pb2

# Global Keys
FIXED_KEY = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
FIXED_IV = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])

def _recv_exact(sock, n):
    buf = b''
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk: return None
        buf += chunk
    return buf

async def get_jwt_token(uid, password):
    data_param = f"{uid}:{password}"
    url = f"https://api.freefireservice.dnc.su/oauth/account:login?data={data_param}"
    async with aiohttp.ClientSession() as session:
        async with session.get(url) as resp:
            text = await resp.text()
            import re
            m = re.search(r'(eyJ[A-Za-z0-9_\-\.=]+)', text)
            return m.group(1) if m else None

async def verify_bot():
    # 1. Load one bot
    Hr = {
        'User-Agent': "Dalvik/2.1.0 (Linux; U; Android 11; ASUS_Z01QD Build/PI)",
        'Connection': "Keep-Alive",
        'Content-Type': "application/x-www-form-urlencoded",
        'X-Unity-Version': "2018.4.11f1",
        'ReleaseVersion': "OB53"
    }
    with open('account_ind.json', 'r', encoding='utf-8') as f:
        accounts = json.load(f)
    bot = accounts[0]
    uid = bot['uid']
    password = bot['password']
    print(f"[*] Testing with UID: {uid}")

    # 2. Get JWT
    token = await get_jwt_token(uid, password)
    if not token:
        print("[!] Failed to get JWT")
        return
    print("[+] JWT obtained")

    # 3. MajorLogin Handshake
    base_url = "https://client.ind.freefiremobile.com"
    ml_req = MajoRLoGinrEq_pb2.MajorLogin()
    ml_req.event_time = "2024-03-20 12:00:00"
    ml_req.game_name = "free fire"
    ml_req.platform_id = 1
    ml_req.client_version = "1.121.2"
    ml_req.system_software = "Android OS 11 / API-30 (RP1A.200720.012)"
    ml_req.system_hardware = "SM-A305F"
    ml_req.telecom_operator = "Jio"
    ml_req.network_type = "4G"
    ml_req.language = "en"
    ml_req.open_id = ""
    ml_req.open_id_type = ""
    ml_req.access_token = token
    ml_req.unique_device_id = "Google|34a7dcdf-a7d5-4cb6-8d7e-3b0e448a0c57"
    ml_req.client_using_version = "7428b253defc164018c604a1ebbfebdf"
    ml_req.client_version_code = "2019121100"
    ml_req.analytics_detail = b"FwQVTgUPX1UaUllDDwcWCRBpWA0FUgsvA1snWlBaO1kFYg=="
    ml_req.extra_info = "KqsHTymw5/5GB23YGniUYN2/q47GATrq7eFeRatf0NkwLKEMQ0PK5BKEk72dPflAxUlEBir6Vtey83XqF593qsl8hwY="
    ml_req.login_open_id_type = 4
    ml_req.graphics_api = "OpenGL ES 3.1"
    ml_req.supported_astc_bitset = 1535
    ml_req.loading_time = 3500
    ml_req.release_channel = "live"
    ml_req.is_vpn = 0
    ml_req.if_push = 1
    ml_req.origin_platform_type = "4"
    ml_req.primary_platform_type = "4"

    cipher = AES.new(FIXED_KEY, AES.MODE_CBC, FIXED_IV)
    pyl_enc = cipher.encrypt(pad(ml_req.SerializeToString(), AES.block_size))

    print("[*] Sending MajorLogin...")
    ssl_context = ssl.create_default_context()
    ssl_context.check_hostname = False
    ssl_context.verify_mode = ssl.CERT_NONE
    async with aiohttp.ClientSession() as session:
        async with session.post(f"{base_url}/MajorLogin", data=pyl_enc, headers=Hr, ssl=ssl_context) as resp:
            resp_body = await resp.read()
            if resp.status != 200:
                print(f"[!] MajorLogin Failed: {resp.status}")
                print(f"[*] Response Body: {resp_body.hex() if resp_body else 'EMPTY'}")
                return
            ml_res_enc = resp_body

        cipher_dec = AES.new(FIXED_KEY, AES.MODE_CBC, FIXED_IV)
        ml_res_dec = unpad(cipher_dec.decrypt(ml_res_enc), AES.block_size)
        ml_res = MajorLoginRes_pb2.MajorLoginRes()
        ml_res.ParseFromString(ml_res_dec)

        server_url = ml_res.server_url
        session_key = ml_res.ak
        session_iv = ml_res.aiv
        session_token = ml_res.token
        print(f"[+] MajorLogin OK. Server: {server_url}")

        # 4. GetLoginData
        print("[*] Sending GetLoginData...")
        headers = {"Authorization": f"Bearer {session_token}"}
        async with session.post(f"{server_url}/GetLoginData", data=pyl_enc, headers=headers) as resp:
            if resp.status != 200:
                print(f"[!] GetLoginData Failed: {resp.status}")
                return
            ld_res_bytes = await resp.read()

        ld_res = PorTs_pb2.GetLoginData()
        ld_res.ParseFromString(ld_res_bytes)
        tcp_target = ld_res.OnLine_IP_Port or ld_res.AccountIP_Port
        print(f"[+] GetLoginData OK. TCP Target: {tcp_target}")

        # 5. TCP Connection
        ip, port = tcp_target.split(":")
        print(f"[*] Connecting to TCP {ip}:{port}...")
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(10)
            sock.connect((ip, int(port)))
            print("[+] TCP Connected")

            # 6. TCP Login
            ml_pyl = ml_req.SerializeToString()
            cipher_enc = AES.new(session_key, AES.MODE_CBC, session_iv)
            enc_pyl = cipher_enc.encrypt(pad(ml_pyl, AES.block_size))
            
            # Header: type(0514 for IND) + zeros(000000) + len(4 hex digits)
            # Use 0514 as default for this test
            header = bytes.fromhex("0514000000" + format(len(enc_pyl), '04x'))
            sock.sendall(header + enc_pyl)
            print("[*] TCP Login sent")

            resp_header = _recv_exact(sock, 8)
            if resp_header:
                print(f"[+] Received response header: {resp_header.hex()}")
                body_len = int.from_bytes(resp_header[6:8], 'big')
                if body_len > 0:
                    body = _recv_exact(sock, body_len)
                    print(f"[+] Received body ({body_len} bytes)")
            
            sock.close()
            print("[!] Test Finished Successfully")
        except Exception as e:
            print(f"[!] TCP Error: {e}")

if __name__ == "__main__":
    asyncio.run(verify_bot())
