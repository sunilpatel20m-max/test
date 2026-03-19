import asyncio
import aiohttp
import ssl
import json
import os
import sys
import re
import uuid
import datetime
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

# Add extracted2 to path for protobuf imports
sys.path.append(os.path.join(os.getcwd(), 'extracted2'))
sys.path.append(os.path.join(os.getcwd(), 'extracted2', 'Pb2'))

import MajoRLoGinrEq_pb2
import MajorLoginRes_pb2
import PorTs_pb2

FIXED_KEY = b'Yg&tc%DEuh6%Zc^8'
FIXED_IV = b'6oyZDr22E3ychjM%'

async def get_garena_token(uid, password):
    url = "https://100067.connect.garena.com/oauth/guest/token/grant"
    headers = {
        "Host": "100067.connect.garena.com",
        "User-Agent": "GarenaMSDK/5.5.2P3(ASUS_Z01QD;Android 9;en-US;IND;)",
        "Content-Type": "application/x-www-form-urlencoded"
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
        async with session.post(url, headers=headers, data=data, ssl=False) as resp:
            if resp.status == 200:
                rj = await resp.json()
                return rj.get("open_id"), rj.get("access_token")
            return None, None

async def try_version(session, base_url, open_id, token, ver, ver_code, headers):
    ml_req = MajoRLoGinrEq_pb2.MajorLogin()
    
    # Matching levelup.py exactly
    ml_req.open_id = open_id
    ml_req.access_token = token
    ml_req.client_version = ver
    ml_req.client_version_code = ver_code
    
    ml_req.event_time = str(datetime.datetime.now())[:-7]
    ml_req.game_name = "free fire"
    ml_req.platform_id = 1
    ml_req.system_software = "Android OS 9 / API-28 (PQ3B.190801.10101846/G9650ZHU2ARC6)"
    ml_req.system_hardware = "Handheld"
    ml_req.telecom_operator = "Verizon"
    ml_req.network_type = "WIFI"
    ml_req.screen_width = 1920
    ml_req.screen_height = 1080
    ml_req.screen_dpi = "280"
    ml_req.processor_details = "ARM64 FP ASIMD AES VMH | 2865 | 4"
    ml_req.memory = 3003
    ml_req.gpu_renderer = "Adreno (TM) 640"
    ml_req.gpu_version = "OpenGL ES 3.1 v1.46"
    ml_req.unique_device_id = "Google|34a7dcdf-a7d5-4cb6-8d7e-3b0e448a0c57"
    ml_req.client_ip = "223.191.51.89"
    ml_req.language = "en"
    ml_req.open_id_type = "4"
    ml_req.device_type = "Handheld"
    
    ml_req.memory_available.version = 55
    ml_req.memory_available.hidden_value = 81
    
    ml_req.platform_sdk_id = 1
    ml_req.network_operator_a = "Verizon"
    ml_req.network_type_a = "WIFI"
    ml_req.client_using_version = "7428b253defc164018c604a1ebbfebdf"
    ml_req.external_storage_total = 36235
    ml_req.external_storage_available = 31335
    ml_req.internal_storage_total = 2519
    ml_req.internal_storage_available = 703
    ml_req.game_disk_storage_available = 25010
    ml_req.game_disk_storage_total = 26628
    ml_req.external_sdcard_avail_storage = 32992
    ml_req.external_sdcard_total_storage = 36235
    ml_req.login_by = 3
    ml_req.library_path = "/data/app/com.dts.freefireth-YPKM8jHEwAJlhpmhDhv5MQ==/lib/arm64"
    ml_req.reg_avatar = 1
    ml_req.library_token = "5b892aaabd688e571f688053118a162b|/data/app/com.dts.freefireth-YPKM8jHEwAJlhpmhDhv5MQ==/base.apk"
    ml_req.channel_type = 3
    ml_req.cpu_type = 2
    ml_req.cpu_architecture = "64"
    ml_req.graphics_api = "OpenGLES2"
    ml_req.supported_astc_bitset = 16383
    ml_req.login_open_id_type = 4
    ml_req.analytics_detail = b"FwQVTgUPX1UaUllDDwcWCRBpWA0FUgsvA1snWlBaO1kFYg=="
    ml_req.loading_time = 13564
    ml_req.release_channel = "android"
    ml_req.extra_info = "KqsHTymw5/5GB23YGniUYN2/q47GATrq7eFeRatf0NkwLKEMQ0PK5BKEk72dPflAxUlEBir6Vtey83XqF593qsl8hwY="
    ml_req.android_engine_init_flag = 110009
    ml_req.if_push = 1
    ml_req.is_vpn = 1
    ml_req.origin_platform_type = "4"
    ml_req.primary_platform_type = "4"
    
    cipher = AES.new(FIXED_KEY, AES.MODE_CBC, FIXED_IV)
    pyl_enc = cipher.encrypt(pad(ml_req.SerializeToString(), AES.block_size))
    
    ssl_context = ssl.create_default_context()
    ssl_context.check_hostname = False
    ssl_context.verify_mode = ssl.CERT_NONE

    try:
        async with session.post(f"{base_url}/MajorLogin", data=pyl_enc, headers=headers, ssl=ssl_context, timeout=10) as resp:
            body = await resp.read()
            if resp.status == 200:
                return True, body, ml_req
            else:
                return False, f"Status {resp.status}: {body.decode('utf-8', errors='ignore')[:100]}", None
    except Exception as e:
        return False, str(e), None

async def main():
    # 1. Load bot
    with open('account_ind.json', 'r') as f:
        bot = json.load(f)[0]
    
    print(f"[*] Logging into Garena for {bot['uid']}...")
    open_id, token = await get_garena_token(bot['uid'], bot['password'])
    if not token:
        print("[-] Garena login failed.")
        return

    # 2. Versions to test (OB52 focused)
    versions = [
        ("1.120.1", "2019118695"),
    ]
    
    urls = [
        "https://loginbp.ggblueshark.com",
        "https://clientbp.ggblueshark.com",
    ]
    
    headers = {
        'User-Agent': "Dalvik/2.1.0 (Linux; U; Android 11; ASUS_Z01QD Build/PI)",
        'Connection': "Keep-Alive",
        'Accept-Encoding': "gzip",
        'Content-Type': "application/x-www-form-urlencoded",
        'Expect': "100-continue",
        'X-Unity-Version': "2018.4.11f1",
        'X-GA': "v1 1",
        'ReleaseVersion': "OB52"
    }

    async with aiohttp.ClientSession() as session:
        for url in urls:
            print(f"[*] Probing {url}...")
            for ver, code in versions:
                print(f"  [>] Testing {ver} ({code})...")
                ok, res, ml_req_obj = await try_version(session, url, open_id, token, ver, code, headers)
                if ok:
                    print(f"\n[+] SUCCESS! Version {ver} worked on {url}")
                    
                    # Decrypt OR parse directly (some servers don't encrypt response)
                    ml_res = MajorLoginRes_pb2.MajorLoginRes()
                    try:
                        # Try direct parse first
                        ml_res.ParseFromString(res)
                        print("    [Info] Response was unencrypted protobuf.")
                    except:
                        # Try decrypt
                        cipher_dec = AES.new(FIXED_KEY, AES.MODE_CBC, FIXED_IV)
                        ml_res_dec = unpad(cipher_dec.decrypt(res), AES.block_size)
                        ml_res.ParseFromString(ml_res_dec)
                        print("    [Info] Response was encrypted.")
                    
                    # MajorLoginRes fields identified by number from ListFields output:
                    # 1: account_uid (14936528050)
                    # 8: token (eyJhbGci...)
                    # 10: url (https://client.ind.freefiremobile.com)
                    # 22: key (b'jP\x0b\x83...')
                    # 23: iv (b'[hx\x8d...')
                    
                    fields_dict = {f[0].number: f[1] for f in ml_res.ListFields()}
                    
                    uid_val = fields_dict.get(1, "Unknown")
                    token_val = fields_dict.get(8, "Unknown")
                    url_val = fields_dict.get(10, "Unknown")
                    key_val = fields_dict.get(22, b"")
                    iv_val = fields_dict.get(23, b"")

                    print(f"    Dynamic URL: {url_val}")
                    print(f"    Session Token: {str(token_val)[:20]}...")
                    print(f"    Account UID: {uid_val}")
                    print(f"    AES Key (Hex): {key_val.hex()}")
                    print(f"    AES IV (Hex): {iv_val.hex()}")
                    
                    # Get Port
                    ld_headers = headers.copy()
                    ld_headers["Authorization"] = f"Bearer {token_val}"
                    ld_headers["Host"] = "clientbp.common.ggbluefox.com"
                    print(f"[*] Fetching Login Data from {url_val}/GetLoginData...")
                    
                    # GetLoginData payload MUST be encrypted with FIXED_KEY/FIXED_IV
                    ld_req_bin = ml_req_obj.SerializeToString()
                    cipher_ld = AES.new(FIXED_KEY, AES.MODE_CBC, FIXED_IV)
                    ld_payload_enc = cipher_ld.encrypt(pad(ld_req_bin, AES.block_size))
                    
                    async with session.post(f"{url_val}/GetLoginData", data=ld_payload_enc, headers=ld_headers, ssl=False) as ld_resp:
                        if ld_resp.status == 200:
                            ld_res_body = await ld_resp.read()
                            ld_res = PorTs_pb2.GetLoginData()
                            ld_res.ParseFromString(ld_res_body)
                            print(f"\n[!] SUCCESS! Dynamic Connection Info Found:")
                            print(f"    TCP Target (Online): {ld_res.Online_IP_Port}")
                            print(f"    TCP Target (Account): {ld_res.AccountIP_Port}")
                            try:
                                print(f"    Account Name: {ld_res.AccountName}")
                            except:
                                pass
                        else:
                            print(f"    [-] GetLoginData failed: Status {ld_resp.status}")
                    return
                else:
                    print(f"  [-] Failed: {res}")

    print("\n[-] All versions failed. Need current version strings from a live capture.")

if __name__ == "__main__":
    asyncio.run(main())
