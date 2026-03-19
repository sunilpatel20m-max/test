import socket
import struct
import threading
import zitado_pb2
import httpx
import time
import re
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import json
from flask import Flask, request, jsonify
import data_pb2
import encode_id_clan_pb2
import reqClan_pb2
import jwt as pyjwt
import os
import asyncio
import aiohttp
import sys
import base64
import hashlib
import datetime

# Add extracted2 to path for protobuf imports
sys.path.append(os.path.join(os.getcwd(), 'extracted2'))
sys.path.append(os.path.join(os.getcwd(), 'extracted2', 'Pb2'))

import MajoRLoGinrEq_pb2
import MajorLoginRes_pb2
import PorTs_pb2
import sQ_pb2

from flask_cors import CORS

app = Flask(__name__)
CORS(app)

# --- GLOBAL SETTINGS ---
freefire_version = "OB52"
key = bytes([89, 103, 38, 116, 99, 37, 68, 69,
             117, 104, 54, 37, 90, 99, 94, 56])
iv = bytes([54, 111, 121, 90, 68, 114, 50, 50,
            69, 51, 121, 99, 104, 106, 77, 37])

JWT_REGEX = re.compile(r'(eyJ[A-Za-z0-9_\-\.=]+)')

# --- GARENA CONSTANTS ---
GARENA_CLIENT_ID = "100067"
GARENA_CLIENT_SECRET = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"

# --- FIXED KEYS FOR MAJORLOGIN ---
FIXED_KEY = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
FIXED_IV = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])

# ==========================================
#  HELPER FUNCTIONS (LOGIN & TOKENS)
# ==========================================

async def get_jwt_token_via_handshake(uid, password, region="IND"):
    """Get JWT token using the official Garena + MajorLogin handshake."""
    login_host = "loginbp.ggblueshark.com"
    
    async with aiohttp.ClientSession() as session:
        # 1. Garena
        url = "https://100067.connect.garena.com/oauth/guest/token/grant"
        data = {
            "uid": str(uid),
            "password": str(password),
            "response_type": "token",
            "client_type": "2",
            "client_secret": GARENA_CLIENT_SECRET,
            "client_id": GARENA_CLIENT_ID
        }
        try:
            async with session.post(url, data=data, timeout=15.0, ssl=False) as resp:
                print(f"[Tokens] Garena {uid} -> {resp.status}", flush=True)
                if resp.status != 200:
                    return None
                j = await resp.json()
                access_token = j.get("access_token")
                open_id = j.get("open_id")
        except Exception as e:
            print(f"[Tokens] Garena Error {uid}: {e}", flush=True)
            return None
        
        if not access_token:
            print(f"[Tokens] Garena No Token {uid}", flush=True)
            return None

        # 2. MajorLogin (Proto Build)
        try:
            msg = MajoRLoGinrEq_pb2.MajorLogin()
            msg.event_time = str(datetime.datetime.now())[:19]
            msg.game_name = "free fire"
            msg.platform_id = 1
            msg.client_version = "1.120.1"
            msg.system_software = "Android OS 9 / API-28 (PQ3B.190801.10101846/G9650ZHU2ARC6)"
            msg.system_hardware = "Handheld"
            msg.telecom_operator = "Verizon"
            msg.network_type = "WIFI"
            msg.screen_width = 1920
            msg.screen_height = 1080
            msg.screen_dpi = "280"
            msg.processor_details = "ARM64 FP ASIMD AES VMH | 2865 | 4"
            msg.memory = 3003
            msg.gpu_renderer = "Adreno (TM) 640"
            msg.gpu_version = "OpenGL ES 3.1 v1.46"
            msg.unique_device_id = "Google|34a7dcdf-a7d5-4cb6-8d7e-3b0e448a0c57"
            msg.client_ip = "223.191.51.89"
            msg.language = "en"
            msg.open_id = str(open_id)
            msg.open_id_type = "4"
            msg.device_type = "Handheld"
            
            msg.memory_available.version = 55
            msg.memory_available.hidden_value = 81
            
            msg.access_token = str(access_token)
            msg.platform_sdk_id = 1
            
            msg.network_operator_a = "Verizon"
            msg.network_type_a = "WIFI"
            msg.client_using_version = "7428b253defc164018c604a1ebbfebdf"
            
            msg.external_storage_total = 36235
            msg.external_storage_available = 31335
            msg.internal_storage_total = 2519
            msg.internal_storage_available = 703
            msg.game_disk_storage_available = 25010
            msg.game_disk_storage_total = 26628
            msg.external_sdcard_avail_storage = 32992
            msg.external_sdcard_total_storage = 36235
            
            msg.login_by = 3
            msg.library_path = "/data/app/com.dts.freefireth-YPKM8jHEwAJlhpmhDhv5MQ==/lib/arm64"
            msg.reg_avatar = 1
            msg.library_token = "5b892aaabd688e571f688053118a162b|/data/app/com.dts.freefireth-YPKM8jHEwAJlhpmhDhv5MQ==/base.apk"
            msg.channel_type = 3
            msg.cpu_type = 2
            msg.cpu_architecture = "64"
            msg.client_version_code = "2019118695"
            msg.graphics_api = "OpenGLES2"
            msg.supported_astc_bitset = 16383
            msg.login_open_id_type = 4
            
            msg.analytics_detail = base64.b64decode("FwQVTgUPX1UaUllDDwcWCRBpWA0FUgsvA1snWlBaO1kFYg==")
            msg.loading_time = 13564
            msg.release_channel = "android"
            msg.extra_info = "KqsHTymw5/5GB23YGniUYN2/q47GATrq7eFeRatf0NkwLKEMQ0PK5BKEk72dPflAxUlEBir6Vtey83XqF593qsl8hwY="
            msg.android_engine_init_flag = 110009
            msg.if_push = 1
            msg.is_vpn = 1
            msg.origin_platform_type = "4"
            msg.primary_platform_type = "4"

            pyl_bytes = msg.SerializeToString()
        except Exception as e:
            print(f"[Tokens] Proto Build Error for {uid}: {e}", flush=True)
            return None
            
        cipher_enc = AES.new(FIXED_KEY, AES.MODE_CBC, FIXED_IV)
        pyl_enc = cipher_enc.encrypt(pad(pyl_bytes, AES.block_size))
        
        ml_headers = {
            "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 11; ASUS_Z01QD Build/PI)",
            "Connection": "Keep-Alive",
            "Accept-Encoding": "gzip",
            "Content-Type": "application/x-www-form-urlencoded",
            "Expect": "100-continue",
            "X-Unity-Version": "2018.4.11f1",
            "X-GA": "v1 1",
            "ReleaseVersion": "OB52"
        }
        
        try:
            async with session.post(f"https://{login_host}/MajorLogin", data=pyl_enc, headers=ml_headers, timeout=15.0, ssl=False) as resp:
                print(f"[Tokens] MajorLogin {uid} -> {resp.status}", flush=True)
                res_body = await resp.read()
                if resp.status != 200:
                    print(f"[Tokens] MajorLogin Fail Body: {res_body.hex()[:100]}", flush=True)
                # 0114 Login Packet structure (Header is 6 bytes)
                # Regional: login_type (0114 for IND)
                # Note: The following lines seem to be from a different context or intended for a different parsing approach.
                # In this function, `ml_res` is used for parsing the response.
                # login_res = MajorLoginRes_pb2.MajorLoginRes()
                # login_res.AccountID = int(self.account_id) # self.account_id is not defined here
                # ml_res.ParseFromString(res_body) # Assuming 'res' was a typo for 'ml_res'
            
            ml_res = MajorLoginRes_pb2.MajorLoginRes()
            try:
                ml_res.ParseFromString(res_body)
            except:
                try:
                    cipher_dec = AES.new(FIXED_KEY, AES.MODE_CBC, FIXED_IV)
                    dec_body = unpad(cipher_dec.decrypt(res_body), AES.block_size)
                    ml_res.ParseFromString(dec_body)
                except Exception as e:
                    print(f"[Tokens] MajorLogin Parse Fail {uid}: {e}", flush=True)
                    return None
            
            # Extract session keys and timestamp
            ak = ml_res.ak
            aiv = ml_res.aiv
            kts = ml_res.kts # This is usually a nanosecond int in OB52
            
            print(f"[DEBUG] MajorLoginRes for {uid}: ID={ml_res.account_id}, KTS={ml_res.kts}, AK={ak.hex() if isinstance(ak, bytes) else '?'}, AIV={aiv.hex() if isinstance(aiv, bytes) else '?'}", flush=True)
            
            return {
                "token": ml_res.token,
                "account_id": str(ml_res.account_id),
                "ak": ak.hex() if isinstance(ak, bytes) else str(ak),
                "aiv": aiv.hex() if isinstance(aiv, bytes) else str(aiv),
                "kts": kts
            }
        except Exception as e:
            print(f"[Tokens] MajorLogin Error {uid}: {e}", flush=True)
            return None


def get_region_from_jwt(jwt_token):
    try:
        if not jwt_token or not isinstance(jwt_token, str): return 'IND'
        decoded = pyjwt.decode(jwt_token, options={"verify_signature": False})
        lock_region = decoded.get('lock_region', 'IND')
        return lock_region.upper()
    except:
        return 'IND'


def get_region_url(region):
    region = region.upper()
    if region == "IND":
        return "https://client.ind.freefiremobile.com"
    elif region in ["BR", "US", "SAC", "NA"]:
        return "https://client.us.freefiremobile.com/"
    else:
        return "https://clientbp.ggblueshark.com/"


def create_join_payload(clan_id):
    message = reqClan_pb2.MyMessage()
    message.field_1 = int(clan_id)
    serialized_data = message.SerializeToString()
    cipher = AES.new(key, AES.MODE_CBC, iv)
    encrypted_data = cipher.encrypt(pad(serialized_data, AES.block_size))
    return encrypted_data


def get_clan_info(base_url, jwt_token, clan_id):
    try:
        json_data = json.dumps({"1": int(clan_id), "2": 1})
        my_data = encode_id_clan_pb2.MyData()
        json_obj = json.loads(json_data)
        my_data.field1 = json_obj["1"]
        my_data.field2 = json_obj["2"]

        data_bytes = my_data.SerializeToString()
        cipher = AES.new(key, AES.MODE_CBC, iv)
        encrypted_info_data = cipher.encrypt(pad(data_bytes, 16))

        info_url = f"{base_url}/GetClanInfoByClanID"

        headers = {
            "Expect": "100-continue",
            "Authorization": f"Bearer {jwt_token}",
            "X-Unity-Version": "2018.4.11f1",
            "X-GA": "v1 1",
            "ReleaseVersion": freefire_version,
            "Content-Type": "application/octet-stream",
            "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 11; SM-A305F Build/RP1A.200720.012)",
            "Host": base_url.replace("https://", ""),
            "Connection": "Keep-Alive",
            "Accept-Encoding": "gzip"
        }

        with httpx.Client(timeout=30.0) as client_info:
            info_response = client_info.post(
                info_url, headers=headers, content=encrypted_info_data)

        if info_response.status_code == 200:
            resp_info = data_pb2.response()
            resp_info.ParseFromString(info_response.content)
            return {
                "clan_name": getattr(resp_info, "special_code", "Unknown"),
                "clan_level": getattr(resp_info, "level", "Unknown")
            }
        else:
            return {"clan_name": "Unknown", "clan_level": "Unknown"}
    except Exception as e:
        return {"clan_name": "Unknown", "clan_level": "Unknown"}


async def get_tokens_for_region(region):
    region = region.upper()
    token_filename = f"token_{region.lower()}.json"
    account_filename = f"account_{region.lower()}.json"
    tokens = []

    if os.path.exists(token_filename):
        try:
            with open(token_filename, "r", encoding="utf-8") as f:
                tokens = json.load(f)
        except: pass

    if not tokens and os.path.exists(account_filename):
        try:
            with open(account_filename, "r", encoding="utf-8") as f:
                accounts = json.load(f)

            print(f"[Tokens] Generating fresh tokens for {len(accounts)} accounts using handshake...", flush=True)
            for i, account in enumerate(accounts):
                uid = account.get("uid")
                password = account.get("password")
                if uid and password:
                    res = await get_jwt_token_via_handshake(uid, password, region)
                    if res:
                        tokens.append({
                            "uid": uid, 
                            "token": res["token"],
                            "ak": res["ak"],
                            "aiv": res["aiv"],
                            "kts": res["kts"]
                        })
                        if (i + 1) % 10 == 0 or (i + 1) == len(accounts):
                            print(f"[Tokens] Progress: {i + 1}/{len(accounts)}", flush=True)
                    else:
                        print(f"[Tokens] Failed to get token for {uid}", flush=True)
                    await asyncio.sleep(0.05)

            if tokens:
                print(f"[Tokens] Saved {len(tokens)} session records to {token_filename}", flush=True)
                with open(token_filename, "w", encoding="utf-8") as f:
                    json.dump(tokens, f, indent=2)
        except Exception as e:
            print(f"[Tokens] Error: {e}")
    return tokens


async def send_single_join_request(session, base_url, token, encrypted_data, uid):
    try:
        url = f"{base_url}/RequestJoinClan"
        host = base_url.replace("https://", "")

        headers = {
            "Expect": "100-continue",
            "Authorization": f"Bearer {token}",
            "X-Unity-Version": "2018.4.11f1",
            "X-GA": "v1 1",
            "ReleaseVersion": freefire_version,
            "Content-Type": "application/octet-stream",
            "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 11; SM-A305F Build/RP1A.200720.012)",
            "Host": host,
            "Connection": "Keep-Alive",
            "Accept-Encoding": "gzip"
        }

        async with session.post(url, headers=headers, data=encrypted_data, timeout=30.0) as response:
            status_code = response.status
            if status_code == 200:
                return {"uid": uid, "status": "success", "status_code": status_code}
            else:
                return {"uid": uid, "status": "failed", "status_code": status_code}

    except asyncio.TimeoutError:
        return {"uid": uid, "status": "failed", "status_code": 408}
    except Exception as e:
        return {"uid": uid, "status": "failed", "status_code": 500}


async def send_bulk_join_requests(clan_id, region, tokens):
    base_url = get_region_url(region)
    encrypted_data = create_join_payload(clan_id)

    successful_requests = 0
    failed_requests = 0

    # Ensure we have valid tokens (refresh if needed)
    tokens = await get_tokens_for_region(region)
    if not tokens:
        return [], 0, 0

    connector = aiohttp.TCPConnector(limit=10, limit_per_host=5)
    async with aiohttp.ClientSession(connector=connector) as session:
        tasks = []
        for account_data in tokens:
            token = account_data.get("token")
            uid = account_data.get("uid")

            if not token:
                continue

            token_region = get_region_from_jwt(token)
            if token_region != region:
                continue

            task = send_single_join_request(
                session, base_url, token, encrypted_data, uid)
            tasks.append(task)

            await asyncio.sleep(0.1)

        results = await asyncio.gather(*tasks, return_exceptions=True)

    for result in results:
        if isinstance(result, Exception):
            failed_requests += 1
            continue

        if result.get("status") == "success":
            successful_requests += 1
        else:
            failed_requests += 1

    return results, successful_requests, failed_requests

# ==========================================
#  ROUTES (CLAN SPAM)
# ==========================================

@app.route('/spam_clan', methods=['GET'])
def spam_clan():
    clan_id = request.args.get('id')
    region = request.args.get('region', 'IND').upper()

    if not clan_id:
        return jsonify({
            "error": "clan_id is required"
        }), 400

    valid_regions = ['IND', 'BR', 'US', 'SAC', 'NA', 'BD']
    if region not in valid_regions:
        return jsonify({
            "error": f"Invalid region"
        }), 400

    try:
        # Run async logic in sync route
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            tokens = loop.run_until_complete(get_tokens_for_region(region))
            
            if not tokens:
                return jsonify({
                    "error": f"No tokens found for region {region}"
                }), 400

            start_time = time.time()
            results, successful_requests, failed_requests = loop.run_until_complete(
                send_bulk_join_requests(clan_id, region, tokens)
            )
            end_time = time.time()

            clan_info = {"clan_name": "Unknown", "clan_level": "Unknown"}
            for account_data in tokens:
                try:
                    token = account_data.get("token")
                    if token:
                        base_url = get_region_url(region)
                        clan_info = get_clan_info(base_url, token, clan_id)
                        break
                except:
                    pass

            total_requests = len(tokens)
            
            response_data = {
                "clan_id": clan_id,
                "clan_name": clan_info.get("clan_name", "Unknown"),
                "region": region,
                "success": successful_requests,
                "failed": failed_requests,
                "total": total_requests,
                "take_time": f"{end_time - start_time:.2f}s"
            }
            return jsonify(response_data)
        finally:
            loop.close()

    except Exception as e:
        print(f"[Spam] Error: {e}")
        return jsonify({
            "error": "Server error"
        }), 500

# ==========================================
#  GLORY FARMER BOT (REWRITTEN - CORRECT PROTOCOL)
# ==========================================

def _enc_varint(n):
    """Encode integer as protobuf varint bytes"""
    buf = []
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            b |= 0x80
        buf.append(b)
        if not n:
            break
    return bytes(buf)

def _make_field_int(field_num, value):
    """Create a protobuf varint field"""
    tag = _enc_varint((field_num << 3) | 0)
    return tag + _enc_varint(value)

def _make_field_str(field_num, value):
    # Create a protobuf length-delimited field
    header = (field_num << 3) | 2
    if isinstance(value, str):
        buf = value.encode('utf-8')
    else:
        buf = value
    return _enc_varint(header) + _enc_varint(len(buf)) + buf

def _make_proto(fields):
    """Recursive protobuf encoder matching xC4.py CrEaTe_ProTo."""
    packet = bytearray()
    for field, value in fields.items():
        if isinstance(value, dict):
            nested = _make_proto(value)
            packet.extend(_make_field_str(field, nested))
        elif isinstance(value, int):
            packet.extend(_make_field_int(field, value))
        elif isinstance(value, str) or isinstance(value, bytes):
            packet.extend(_make_field_str(field, value))
    return bytes(packet)

def _recv_exact(sock, n):
    """Read exactly n bytes from socket"""
    buf = b''
    while len(buf) < n:
        try:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                return None
            buf += chunk
        except Exception:
            return None
    return buf

class GloryFarmer:
    """
    Automated Glory Farmer for Free Fire (OB52).
    Performs dynamic handshake via HTTP and then maintains TCP connection.
    """
    def __init__(self, uid, password, region='IND', is_leader=False, team_members=None):
        self.uid = str(uid)
        self.password = password
        self.region = region.upper()
        self.running = True
        self.is_leader = is_leader
        self.member_uids = team_members or []
        self.sock = None
        self.key = key
        self.iv = iv
        self.force_0515 = False
        self.squad_created_evt = threading.Event()
        
        # Connection params (fetched via handshake)
        self.online_target = None
        self.whisper_target = None
        self.online_sock = None
        self.whisper_sock = None
        self.session_token = None
        self.account_id = None # Actual account ID (149...)
        self.timestamp = None
        
        # Regional settings
        # Regional settings
        if self.region == "IND":
            self.pkt_type = "0515" # Standardize on global opcode
            self.login_type = "0115" # Standardize on global login
            self.chat_type = "1215" 
        elif self.region == "BD":
            self.pkt_type = "0519"
            self.login_type = "0115"
            self.chat_type = "1215"
        else:
            self.pkt_type = "0515"
            self.login_type = "0115"
            self.chat_type = "1215"
        
        # Session state
        self.clan_id = None
        self.clan_auth = None
        
        # Matchmaking state
        self.group_id = None
        self.secret_code = None
        self.recruit_code = None

    async def _get_garena_token(self, session):
        """Obtain Garena Guest access token."""
        url = "https://100067.connect.garena.com/oauth/guest/token/grant"
        data = {
            "uid": self.uid,
            "password": self.password,
            "response_type": "token",
            "client_type": "2",
            "client_secret": GARENA_CLIENT_SECRET,
            "client_id": GARENA_CLIENT_ID
        }
        async with session.post(url, data=data, ssl=False) as resp:
            if resp.status == 200:
                j = await resp.json()
                return j.get("open_id"), j.get("access_token")
        return None, None


    async def _do_http_handshake(self):
        """Dynamic handshake: Garena -> MajorLogin -> GetLoginData."""
        res = await get_jwt_token_via_handshake(self.uid, self.password, self.region)
        if not res:
            print(f"[Glory] {self.uid} Handshake failed", flush=True)
            return False
            
        self.session_token = res["token"]
        # Prioritize actual account_id (Field 1) from MajorLoginRes
        self.account_id = res.get("account_id") or self.account_id
        self.key = bytes.fromhex(res["ak"]) if isinstance(res["ak"], str) else res["ak"]
        self.iv = bytes.fromhex(res["aiv"]) if isinstance(res["aiv"], str) else res["aiv"]
        self.timestamp = res["kts"]
        
        async with aiohttp.ClientSession() as session:
            # 3. GetLoginData
            ld_url = get_region_url(self.region)
            
            headers = {
                'Expect': '100-continue',
                'Authorization': f'Bearer {self.session_token}',
                'X-Unity-Version': '2018.4.11f1',
                'X-GA': 'v1 1',
                'ReleaseVersion': 'OB52',
                'Content-Type': 'application/x-www-form-urlencoded',
                'User-Agent': 'Dalvik/2.1.0 (Linux; U; Android 10; G011A Build/PI)',
                'Host': 'clientbp.ggblueshark.com',
                'Connection': 'close',
                'Accept-Encoding': 'gzip, deflate, br',
            }
            if self.region == "ME":
                headers["Host"] = "clientbp.common.ggbluefox.com"
            else:
                headers["Host"] = ld_url.split("https://")[1].split("/")[0] if "https://" in ld_url else "clientbp.ggblueshark.com"
            
            # Use same payload as token gen
            payload_hex = "3a07312e3131312e32aa01026172b201203535656437353966636639346638353831336535376232656338343932663563ba010134ea0140366662376664656638363538666430333137346564353531653832623731623231646238313837666130363132633865616631623633616136383766316561659a060134a2060134"
            payload = bytes.fromhex(payload_hex)
            cipher_enc = AES.new(FIXED_KEY, AES.MODE_CBC, FIXED_IV)
            pyl_enc = cipher_enc.encrypt(pad(payload, AES.block_size))
            
            if not ld_url.endswith("/"):
                ld_url += "/"
            async with session.post(f"{ld_url}GetLoginData", data=pyl_enc, headers=headers, ssl=False) as resp:
                if resp.status != 200:
                    print(f"[Glory] {self.uid} GetLoginData failed: {resp.status}", flush=True)
                    return False
                ld_body = await resp.read()
                
            try:
                # Can be gzipped
                if resp.headers.get('Content-Encoding') == 'gzip':
                    import gzip
                    ld_body = gzip.decompress(ld_body)
                
                cipher_dec = AES.new(FIXED_KEY, AES.MODE_CBC, FIXED_IV)
                ld_body = unpad(cipher_dec.decrypt(ld_body), AES.block_size)
            except: pass
                
            ld_res = PorTs_pb2.GetLoginData()
            ld_res.ParseFromString(ld_body)
            
            # Assign values mapped to the bot instance
            self.account_id = str(getattr(ld_res, 'AccountUID', ''))
            self.timestamp = int(datetime.datetime.now().timestamp())
            
            ports_obj = PorTs_pb2.GetLoginData()
            ports_obj.ParseFromString(ld_body)
            
            self.online_host = ports_obj.Online_IP_Port.split(":")[0]
            self.whisper_host = ports_obj.AccountIP_Port.split(":")[0]
            self.clan_id = getattr(ports_obj, 'Clan_ID', 0)
            self.clan_auth = getattr(ports_obj, 'Clan_Compiled_Data', "")
            
            print(f"[Glory] {self.uid} GetLoginData OK for {self.account_id} ({self.region})")
            
            self.online_target = getattr(ld_res, 'Online_IP_Port', b'').decode('utf-8') if isinstance(getattr(ld_res, 'Online_IP_Port', None), bytes) else getattr(ld_res, 'Online_IP_Port', None)
            self.whisper_target = getattr(ld_res, 'AccountIP_Port', b'').decode('utf-8') if isinstance(getattr(ld_res, 'AccountIP_Port', None), bytes) else getattr(ld_res, 'AccountIP_Port', None)
            
            # print(f"[Glory] {self.uid} Targets: Online={self.online_target}, Whisper={self.whisper_target}", flush=True)
            
            if not self.online_target and not self.whisper_target:
                print(f"[Glory] {self.uid} No TCP targets found", flush=True)
                return False
            
            return True

    def _make_packet(self, proto_bytes, pkt_type):
        """Final Header Logic: 100% PCAP Matching."""
        cipher = AES.new(FIXED_KEY, AES.MODE_CBC, FIXED_IV)
        enc = cipher.encrypt(pad(proto_bytes, AES.block_size))
        
        l = len(enc)
        # PCAP Frame 4210 shows 0514 0000 02b0 -> 02 is first byte of 16-bit len
        # Logic: pk_type(2) + 0000(2) + big_endian_len(2)
        header = bytes.fromhex(pkt_type + "0000") + l.to_bytes(2, 'big')
        return header + enc

    def connect(self):
        """Main entry point: Handshake -> TCP Connect -> Login -> Listen."""
        print(f"[Glory] {self.uid} Starting connect sequence...", flush=True)
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        if not loop.run_until_complete(self._do_http_handshake()):
            print(f"[Glory] {self.uid} Handshake failed", flush=True)
            return

        while self.running:
            try:
                if self.online_target:
                    o_ip, o_port = self.online_target.split(":")
                    self.online_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    self.online_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    self.online_sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                    self.online_sock.settimeout(15)
                    self.online_sock.connect((o_ip, int(o_port)))
                    
                if self.whisper_target:
                    w_ip, w_port = self.whisper_target.split(":")
                    self.whisper_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    self.whisper_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    self.whisper_sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                    self.whisper_sock.settimeout(15)
                    self.whisper_sock.connect((w_ip, int(w_port)))
                    
                print(f"[Glory] {self.uid} Connected to TCP servers", flush=True)
                
                if self._login():
                    print(f"[Glory] {self.uid} Login OK on both servers", flush=True)
                    if self.online_sock:
                        threading.Thread(target=self._listen, args=(self.online_sock, "Online"), daemon=True).start()
                    if self.whisper_sock:
                        threading.Thread(target=self._listen, args=(self.whisper_sock, "Whisper"), daemon=True).start()
                    
                    threading.Thread(target=self._heartbeat, daemon=True).start()
                    
                    if self.is_leader:
                        print(f"[Glory] {self.uid} Acting as SQUAD LEADER - Waiting 10s for stability...")
                        time.sleep(10)

                        try:
                            self.squad_created_evt.clear()
                            self._create_squad()
                            # Short wait for server processing
                            time.sleep(2)
                            
                            if self.squad_created_evt.wait(timeout=10):
                                print(f"[Glory] {self.uid} SQUAD OK confirmation received")
                                time.sleep(1)
                                self._config_squad()
                                time.sleep(1)
                            else:
                                print(f"[Glory] {self.uid} SQUAD confirmation timeout - proceeding anyway")
                                self._config_squad() 

                            # Always attempt invites if we are leader and have members
                            if self.is_leader and hasattr(self, 'member_uids') and self.member_uids:
                                for m_id in self.member_uids:
                                    self._invite_player(m_id)
                                    time.sleep(1)
                                
                        except (ConnectionResetError, ConnectionAbortedError, socket.error) as e:
                            print(f"[Glory] {self.uid} Connection aborted during SQUAD cycle: {e}. Retrying...")
                            self.force_0515 = True
                            if self.online_sock: self.online_sock.close()
                            if self.whisper_sock: self.whisper_sock.close()
                            time.sleep(5)
                            continue # Re-run loop with force_0515
                        except (ConnectionError, socket.error) as e:
                            print(f"[Glory] {self.uid} Squad Creation Cycle FAILED: {e}", flush=True)
                            raise
                        
                    # Readiness for everyone
                    time.sleep(5)
                    self._send_ready()
                    
                    if self.is_leader:
                        # Only leader attempts to start matchmaking after members join
                        print(f"[Glory] {self.uid} Leader waiting for members to join...")
                        time.sleep(15)
                        self._start_match()
                    
                    while self.running:
                        time.sleep(1)
                else:
                    print(f"[Glory] {self.uid} Login FAILED", flush=True)
                    
            except Exception as e:
                print(f"[Glory] {self.uid} CRITICAL ERROR: {e}", flush=True)
                import traceback
                traceback.print_exc()
            finally:
                self.cleanup()
            
            if self.running:
                print(f"[Glory] {self.uid} Reconnecting in 10 seconds...", flush=True)
                time.sleep(10)

    def _login(self):
        """Craft and send the 22-byte structured login packet."""
        target_login_type = "0115"
        
        token_hex = self.session_token.encode().hex()
        # Use FIXED_KEY/FIXED_IV for all IND traffic as per stable member behavior
        cipher = AES.new(FIXED_KEY, AES.MODE_CBC, FIXED_IV)
        enc_token = cipher.encrypt(pad(bytes.fromhex(token_hex), AES.block_size))
        
        # 22-Byte Structured Header:
        # 1. OpCode (2 bytes)
        # 2. Account ID Hex (8 bytes / 16 chars)
        # 3. Timestamp Hex (8 bytes / 16 chars) - From MajorLoginRes
        # 4. Length (4 bytes / 8 chars)
        
        acc_hex = hex(int(self.account_id))[2:].zfill(16)
        
        # Use server-provided kts (high-precision timestamp)
        ts_hex = hex(int(self.timestamp))[2:].zfill(16)
        
        l_hex = hex(len(enc_token))[2:].zfill(8)
        # 22-Byte Header: target_login_type(4) + acc_hex(16) + ts_hex(16) + l_hex(8) = 44 hex chars
        header_hex = target_login_type + acc_hex + ts_hex + l_hex
        header = bytes.fromhex(header_hex)
        packet = header + enc_token
        
        try:
            if self.online_sock: self.online_sock.send(packet)
            if self.whisper_sock: self.whisper_sock.send(packet)
            return True
        except:
            return False
        
    def _listen(self, sock, label):
        sock.settimeout(120)
        while self.running:
            try:
                # Read OpCode (2 bytes)
                op_raw = _recv_exact(sock, 2)
                if not op_raw: break
                
                type_hex = op_raw.hex()
                
                # Dynamic Header Parsing
                if op_raw[0] in [0x0b, 0x1e]:
                    # 5-byte header: Op(1) + Len(4)
                    # We already read 2 bytes, so read 3 more for length
                    rem_len = _recv_exact(sock, 3)
                    if not rem_len: break
                    # Combining accidentally read op_raw[1] with rem_len for 4-byte len
                    total_len_bytes = op_raw[1:2] + rem_len
                    enc_len = int.from_bytes(total_len_bytes, 'big')
                else:
                    # 6-byte header: Op(2) + 0000(2) + Len(2)
                    # We read 2 chars of op, now read 4 more for padding + len
                    rem_header = _recv_exact(sock, 4)
                    if not rem_header: break
                    # Length is usually in the last 2 bytes of 6-byte header
                    enc_len = int.from_bytes(rem_header[2:4], 'big')
                
                if enc_len <= 0 or enc_len > 30000:
                    continue
                
                body = _recv_exact(sock, enc_len)
                if not body: break
                
                cipher = AES.new(FIXED_KEY, AES.MODE_CBC, FIXED_IV)
                try:
                    dec = unpad(cipher.decrypt(body), AES.block_size)
                    self._handle_packet(type_hex, dec, label)
                except Exception:
                    # Some packets (like heartbeat replies) might not follow symmetric padding
                    pass
                    
            except Exception as e:
                # print(f"[Glory] {self.uid} Listen Loop Error ({label}): {e}")
                break

    def _handle_packet(self, type_hex, data, label):
        try:
            # Auto-Accept Invite (Legacy 05XX types)
            if label == "Online" and type_hex in ["0503", "0516", "0501", "0521"]:
                owner_uid = self._extract_field(data, (5, 1))
                team_session = self._extract_field(data, (5, 8))
                if owner_uid and team_session:
                    o_uid = owner_uid.decode() if isinstance(owner_uid, bytes) else str(owner_uid)
                    t_ses = team_session.decode() if isinstance(team_session, bytes) else str(team_session)
                    print(f"[Glory] {self.uid} Invite from {o_uid}", flush=True)
                    self._send_accept_sq(o_uid, t_ses)
            
            # Handle Squad Data (0500 / 0514 / 0515 / 0600)
            if type_hex in ["0500", "0514", "0515", "0600"]:
                # Signal that squad is ready for config
                self.squad_created_evt.set()
                try:
                    owner_uid_b = self._extract_field(data, (5, 1))
                    chat_code_b = self._extract_field(data, (5, 14))
                    if owner_uid_b and chat_code_b:
                        o_uid = owner_uid_b.decode() if isinstance(owner_uid_b, bytes) else str(owner_uid_b)
                        c_code = chat_code_b.decode() if isinstance(chat_code_b, bytes) else str(chat_code_b)
                        print(f"[Glory] {self.uid} Squad Data: Owner={o_uid}, ChatCode={c_code}", flush=True)
                        self._auth_chat(o_uid, c_code)
                except Exception: pass
            
            # Extract Squad Info for Leader
            if self.is_leader and label == "Online":
                sq_info = self._extract_field(data, (5,))
                if sq_info:
                    self._handle_squad_info(sq_info)

        except Exception as e:
            print(f"[Glory] {self.uid} Handle Error ({type_hex}): {e}", flush=True)

    def _extract_field(self, data, tag_path):
        curr_data = data
        for depth, target_tag in enumerate(tag_path):
            i = 0; found = False
            while i < len(curr_data):
                try:
                    tag_byte = curr_data[i]; i += 1
                    f_num = tag_byte >> 3
                    w_type = tag_byte & 0x07
                    
                    val = 0; shift = 0
                    while True:
                        b = curr_data[i]; i += 1
                        val |= (b & 0x7F) << shift
                        if not (b & 0x80): break
                        shift += 7
                    
                    if f_num == target_tag:
                        if w_type == 0:
                            if depth == len(tag_path) - 1: return val
                            return None
                        elif w_type == 2:
                            field_data = curr_data[i:i+val]
                            if depth == len(tag_path) - 1: return field_data
                            curr_data = field_data; found = True; break
                        else:
                            if w_type == 1: i += 8
                            elif w_type == 5: i += 4
                    else:
                        if w_type == 2: i += val
                        elif w_type == 1: i += 8
                        elif w_type == 5: i += 4
                except: return None
            if not found: return None
        return None

    def _send_accept_sq(self, owner_uid, team_session):
        # Based on ArohiAccepted from levelup.py
        # f9 corresponds to the inner message at field 9
        f9 = (_make_field_int(2, 161) + 
              _make_field_str(4, "y[WW") + 
              _make_field_int(6, 11) + 
              _make_field_str(8, "1.114.18") + 
              _make_field_int(9, 3) + 
              _make_field_int(10, 1))
        
        # f2 corresponds to the message at field 2
        f2 = (_make_field_int(1, int(owner_uid)) + 
              _make_field_int(3, int(owner_uid)) + # Levelup uses owner_uid for field 3 as well
              _make_field_int(8, 1) + 
              _make_field_str(9, f9) + 
              _make_field_str(10, team_session))
        
        proto = _make_field_int(1, 4) + _make_field_str(2, f2)
        pkt = self._make_packet(proto, self.pkt_type)
        if self.online_sock: self.online_sock.sendall(pkt)
        time.sleep(1)
        self._send_ready()

    def _send_ready(self):
        """Action 9: Squad Readiness Signaling with IDC3 marker."""
        print(f"[Glory] {self.uid} sending Action 9 (Ready)")
        
        # Payload aligned with GLORY source 'start_autooo'
        fields = {
            1: 9,
            2: {
                1: int(self.account_id),
                7: {
                    1: "IDC3",
                    2: 128,
                    3: "ME"
                }
            }
        }
        proto = _make_proto(fields)
        pkt = self._make_packet(proto, "0515")
        if self.online_sock:
            self.online_sock.send(pkt)
            print(f"[Glory] {self.uid} READY! (0515)")

    def _start_match(self):
        # Action 3: Start Match / Create Room
        fields = {1: 3}
        proto = _make_proto(fields)
        pkt_type = "0515"
        pkt = self._make_packet(proto, pkt_type)
        if self.online_sock: self.online_sock.sendall(pkt)
        print(f"[Glory] {self.uid} MATCH START! ({pkt_type})")

    def _pre_squad_handshake(self):
        """No longer used for OB52."""
        pass

    def _create_squad(self):
        """Action 1: Join/Create Squad with IDC1 marker."""
        print(f"[Glory] {self.uid} sending Action 1 (Create Squad/Join)")
        
        # Payload aligned with GLORY source 'skwad_maker'
        fields = {
            1: 1,
            2: {
                1: int(self.account_id), # Some region require ID in Action 1
                2: "\u0001",
                3: 3, # 3 = Squad Mode
                4: 1,
                5: "en",
                9: 1,
                11: 1,
                13: 1,
                14: {
                    2: 5756,
                    6: 11,
                    8: "1.120.1",
                    9: 3,
                    10: 2
                }
            }
        }
        proto = _make_proto(fields)
        pkt = self._make_packet(proto, "0515")
        if self.online_sock:
            self.online_sock.send(pkt)
            print(f"[Glory] {self.uid} SQUAD Creation Sent (0515)")

    def _config_squad(self):
        """Action 17: Squad Configuration."""
        pkt_type = "0515"
        # Match GLORY source 'changes' exactly
        fields = {
            1: 17, 
            2: {
                1: int(self.account_id), 
                2: 1, 
                3: 4, 
                4: 62, 
                5: "\u001a", 
                8: 5, 
                13: 329
            }
        }
        proto = _make_proto(fields)
        pkt = self._make_packet(proto, pkt_type)
        if self.online_sock:
            self.online_sock.send(pkt)
            print(f"[Glory] {self.uid} SQUAD Config Sent ({pkt_type})")

    def _invite_player(self, target_account_id):
        """Action 2: Invite Player to Squad."""
        pkt_type = "0515"
        # Match GLORY source 'invite_skwad' exactly
        fields = {
            1: 2,
            2: {
                1: int(target_account_id),
                2: 1,
                3: 1,
                5: 1,
                6: 1
            }
        }
        proto = _make_proto(fields)
        pkt = self._make_packet(proto, pkt_type)
        if self.online_sock:
            self.online_sock.send(pkt)
            print(f"[Glory] {self.uid} INVITE {target_account_id} Sent ({pkt_type})")

    def _auth_chat(self, owner_uid, chat_code):
        # 1215 Chat/Squad Authentication on Whisper socket
        # OB52 Standard: Type 3 for Squad Chat Auth
        try:
            f2 = _make_field_int(1, int(owner_uid)) + _make_field_str(3, "en") + _make_field_str(4, str(chat_code))
            proto = _make_field_int(1, 3) + _make_field_str(2, f2)
            pkt = self._make_packet(proto, self.chat_type) # Use regional chat_type
            if self.whisper_sock:
                self.whisper_sock.sendall(pkt)
                print(f"[Glory] {self.uid} Chat/Squad Auth Sent ({self.chat_type}, T=3)", flush=True)
        except Exception as e:
            print(f"[Glory] {self.uid} Chat Auth Error: {e}", flush=True)

    def _auth_clan(self):
        # Mandatory 1201 Clan Auth on Whisper socket
        try:
            # Type 3, Field 2: {1: ClanID, 2: 1, 4: CompiledData}
            c_id = self.clan_id if hasattr(self, 'clan_id') else 0
            c_auth = self.clan_auth if hasattr(self, 'clan_auth') else ""
            
            f2 = _make_field_int(1, int(c_id)) + _make_field_int(2, 1) + _make_field_str(4, str(c_auth))
            proto = _make_field_int(1, 3) + _make_field_str(2, f2)
            pkt = self._make_packet(proto, "1201")
            
            if self.whisper_sock:
                self.whisper_sock.sendall(pkt)
                print(f"[Glory] {self.uid} Clan Auth Sent (1201) ID={c_id}", flush=True)
        except Exception as e:
            print(f"[Glory] {self.uid} Clan Auth Error: {e}", flush=True)

    def _handle_squad_info(self, sq_info):
        """Extract GroupID and codes from squad info packet (IND Aligned)."""
        # Field 1 = GroupID (Owner UID) in IND OB52
        g_id = self._extract_field(sq_info, (1,)) 
        if g_id and isinstance(g_id, int):
            self.group_id = g_id
            print(f"[Glory] {self.uid} Detected GroupID: {self.group_id}")

        # Field 8 = Secret/Hash Code in IND OB52
        s_code = self._extract_field(sq_info, (8,))
        if s_code:
            if isinstance(s_code, bytes):
                try: s_code = s_code.hex()
                except: pass
            self.secret_code = s_code
            print(f"[Glory] {self.uid} Detected SecretCode: {self.secret_code}")

    def _start_match(self):
        """Action type 3 with JSON payload for matchmaking (OpCode 0514/0515/0519)."""
        if not self.group_id:
            print(f"[Glory] {self.uid} CANNOT Start Match: No GroupID!")
            return

        pkt_type = "0514" if self.region == "IND" else self.pkt_type
        
        payload = {
            "GroupID": self.group_id,
            "Group": self.group_id,
            "Map": 12,
            "Game": 1,
            "Match": 1,
            "MemberNum": 4,
            "Code": self.secret_code or "",
            "Recruit": self.recruit_code or "",
            "Version": 5,
            "Action": 3
        }
        
        js_data = json.dumps(payload)
        f2 = _make_field_int(1, 1) + _make_field_str(2, js_data)
        proto = _make_field_int(1, 3) + _make_field_str(2, f2)
        
        pkt = self._make_packet(proto, pkt_type)
        if self.online_sock:
            self.online_sock.sendall(pkt)
            print(f"[Glory] {self.uid} START MATCH Sent ({pkt_type}): {payload}")

    def _exit_match(self):
        """Send action type 7 to exit match."""
        # Note: Exiting on Spawn Island might deduct Honor Score
        f2 = _make_field_int(1, int(self.account_id))
        proto = _make_field_int(1, 7) + _make_field_str(2, f2)
        pkt = self._make_packet(proto, self.pkt_type)
        if self.online_sock:
            self.online_sock.sendall(pkt)
            print(f"[Glory] {self.uid} EXIT MATCH Sent (Action 7)")

    def _auth_clan(self):
        # Action 1201 for Clan Auth (OpCode b100)
        fields = {1: 1201}
        proto = _make_proto(fields)
        pkt = self._make_packet(proto, "b100")
        
        if self.whisper_sock:
            # IND/BD often requires "1201" auth on Whisper
            self.whisper_sock.sendall(pkt)
            print(f"[Glory] {self.uid} Clan Auth Sent (1201) -> Whisper ONLY")

    def _auth_global(self):
        """Action type 3 for Global Auth (OpCode 1215). Not typically needed for headless farming."""
        pass

    def _heartbeat(self):
        # Immediate first heartbeat
        # print(f"[Glory] {self.uid} Starting Heartbeat Thread", flush=True)
        while self.running:
            try:
                # Standard plain 6-byte heartbeat
                heartbeat_pkt = bytes.fromhex("090000000000")
                if self.online_sock: 
                    self.online_sock.sendall(heartbeat_pkt)
                    # print(f"[Glory] {self.uid} Online Heartbeat Sent", flush=True)
                if self.whisper_sock: self.whisper_sock.sendall(heartbeat_pkt)
            except:
                pass
            
            # Wait 15 seconds for next heartbeat
            for _ in range(30): # Split sleep for faster exit
                if not self.running: break
                time.sleep(0.5)

    def _auth_chat(self, owner_uid, chat_code):
        pkt_type = "1214" if self.region == "IND" and not getattr(self, 'force_0515', False) else "1215"
        # Match xC4.py AutH_Chat (Action 3?)
        # T=3 is Global/Squad Auth
        fields = {
            1: 3, 
            2: {
                1: int(owner_uid), 
                3: "en", 
                4: str(chat_code)
            }
        }
        proto = _make_proto(fields)
        pkt = self._make_packet(proto, pkt_type)
        if self.whisper_sock:
            self.whisper_sock.sendall(pkt)
            print(f"[Glory] {self.uid} Chat Auth Sent ({pkt_type})")

    def cleanup(self):
        # Only close sockets, don't stop the bot's running status
        if self.online_sock:
            try: self.online_sock.close()
            except: pass
        self.online_sock = None
        if self.whisper_sock:
            try: self.whisper_sock.close()
            except: pass
        self.whisper_sock = None


def start_glory_thread(uid, password, region='IND', is_leader=False, team_members=None):
    bot = GloryFarmer(uid, password, region, is_leader, team_members)
    t = threading.Thread(target=bot.connect, daemon=True)
    t.start()
    return t


@app.route('/start_glory', methods=['GET'])
def start_glory():
    region = request.args.get('region', 'IND').upper()
    try: limit = int(request.args.get('count', 100))
    except: limit = 100
    
    acc_file = f"account_{region.lower()}.json"
    if not os.path.exists(acc_file):
        return jsonify({"error": "Account file not found"}), 400
        
    with open(acc_file, "r", encoding="utf-8") as f:
        accounts = json.load(f)
        
    started = 0
    print(f"[Glory] Starting {limit} bots for {region}...", flush=True)
    for acc in accounts:
        if started >= limit: break
        uid = acc.get("uid")
        password = acc.get("password")
        if uid and password:
            start_glory_thread(uid, password, region)
            started += 1
            time.sleep(1)
            
    return jsonify({"status": "Glory Farming Started", "region": region, "count": started})


@app.route('/auto_farm', methods=['GET'])
def auto_farm():
    region = request.args.get('region', 'IND').upper()
    try: limit = int(request.args.get('count', 4))
    except: limit = 4
    
    acc_file = f"account_{region.lower()}.json"
    if not os.path.exists(acc_file):
        return jsonify({"error": "Account file not found"}), 400
        
    with open(acc_file, "r", encoding="utf-8") as f:
        accounts = json.load(f)
        
    if len(accounts) < limit:
        return jsonify({"error": f"Need at least {limit} accounts"}), 400
        
    leader = accounts[0]
    members = accounts[1:limit]
    
    member_acc_ids = [m["account_id"] for m in members]
    
    print(f"[Glory] Launching AUTO FARM MODE", flush=True)
    
    start_glory_thread(leader["uid"], leader["password"], region, True, member_acc_ids)
    
    started = 1
    for m in members:
        start_glory_thread(m["uid"], m["password"], region, False, [])
        started += 1
        time.sleep(1)
        
    return jsonify({"status": "Auto Farm Started", "leader": leader["uid"], "members": member_acc_ids})


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5009,
        debug=False
    )