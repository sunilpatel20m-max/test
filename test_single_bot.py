import asyncio
import aiohttp
import socket
import threading
import time
import os
import sys
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

# Add paths for protobufs
sys.path.append(os.path.join(os.getcwd(), 'extracted2'))
sys.path.append(os.path.join(os.getcwd(), 'extracted2', 'Pb2'))

import MajoRLoGinrEq_pb2
import MajorLoginRes_pb2
import PorTs_pb2

# Constants from spam.py
GARENA_CLIENT_ID = "100067"
GARENA_CLIENT_SECRET = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
FIXED_KEY = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
FIXED_IV = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])

def _enc_varint(n):
    buf = []
    while True:
        b = n & 0x7F
        n >>= 7
        if n: b |= 0x80
        buf.append(b)
        if not n: break
    return bytes(buf)

def _make_field_int(f, v):
    tag = _enc_varint((f << 3) | 0)
    return tag + _enc_varint(v)

class GloryFarmerTest:
    def __init__(self, uid, password):
        self.uid = str(uid)
        self.password = password
        self.key = FIXED_KEY
        self.iv = FIXED_IV

    async def run(self):
        async with aiohttp.ClientSession() as session:
            # 1. Garena
            print(f"[*] Logging into Garena for {self.uid}...")
            url = "https://100067.connect.garena.com/oauth/guest/token/grant"
            headers = {
                "Host": "100067.connect.garena.com",
                "User-Agent": "GarenaMSDK/4.0.19P4(G011A ;Android 10;en;EN;)",
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept-Encoding": "gzip, deflate, br",
                "Connection": "close",
            }
            data = {
                "uid": f"{self.uid}",
                "password": f"{self.password}",
                "response_type": "token",
                "client_type": "2",
                "client_secret": GARENA_CLIENT_SECRET,
                "client_id": GARENA_CLIENT_ID
            }
            async with session.post(url, data=data, headers=headers, ssl=False) as resp:
                if resp.status != 200:
                    txt = await resp.text()
                    return print(f"Garena failed: {resp.status} - {txt}")
                j = await resp.json()
                open_id = j.get("open_id")
                access_token = j.get("access_token")
                print(f"[+] Garena Token: {access_token[:10]}...")

            # 2. MajorLogin (TOKEN_MAKER)
            print("[*] MajorLogin (Binary Template)...")
            OLD_ACCESS_TOKEN = "ff90c07eb9815af30a43b4a9f6019516e0e4c703b44092516d0defa4cef51f2a"
            OLD_OPEN_ID = "996a629dbcdb3964be6b6978f5d814db"
            
            # Using the big hex from main.py
            template_hex = "1a13323032352d30372d33302031313a30323a3531220966726565206669726528013a07312e3132302e31422c416e64726f6964204f5320372e312e32202f204150492d323320284e32473438482f373030323530323234294a0848616e6468656c645207416e64726f69645a045749464960c00c68840772033332307a1f41524d7637205646507633204e454f4e20564d48207c2032343635207c203480019a1b8a010f416472656e6f2028544d292036343092010d4f70656e474c20455320332e319a012b476f6f676c657c31663361643662372d636562342d343934622d383730622d623164616364373230393131a2010c3139372e312e31322e313335aa0102656eb201203939366136323964626364623339363462653662363937386635643831346462ba010134c2010848616e6468656c64ca011073616d73756e6720534d2d473935354eea014066663930633037656239383135616633306134336234613966363031393531366530653463373033623434303932353136643064656661346365663531663261f00101ca0207416e64726f6964d2020457494649ca03203734323862323533646566633136343031386336303461316562626665626466e003daa907e803899b07f003bf0ff803ae088004999b078804daa9079004999b079804daa907c80403d204262f646174612f6170702f636f6d2e6474732e667265656669726574682d312f6c69622f61726de00401ea044832303837663631633139663537663261663465376665666630623234643964397c2f646174612f6170702f636f6d2e6474732e667265656669726574682d312f626173652e61706bf00403f804018a050233329a050a32303139313138363933a80503b205094f70656e474c455332b805ff7fc00504e005dac901ea0507616e64726f6964f2055c4b71734854394748625876574c6668437950416c52526873626d43676542557562555551317375746d525536634e30524f3751453141486e496474385963784d614c575437636d4851322b7374745279377830663935542b6456593d8806019006019a060134a2060134b2061e40001147550d0c074f530b4d5c584d57416657545a065f2a091d6a0d5033"
            pyl_bytes = bytes.fromhex(template_hex)
            pyl_bytes = pyl_bytes.replace(OLD_ACCESS_TOKEN.encode(), access_token.encode())
            pyl_bytes = pyl_bytes.replace(OLD_OPEN_ID.encode(), open_id.encode())
            
            # Update date
            now = str(asyncio.get_event_loop().time()) # Not great but work for test
            # In main.py: now = str(datetime.now())[:len(str(now))-7]
            import datetime
            now_str = str(datetime.datetime.now())[:19]
            pyl_bytes = pyl_bytes.replace(b"2025-07-30 11:02:51", now_str.encode())
            
            cipher_enc = AES.new(FIXED_KEY, AES.MODE_CBC, FIXED_IV)
            pyl_enc = cipher_enc.encrypt(pad(pyl_bytes, AES.block_size))
            
            ml_headers = {
                "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 7.1.2; ASUS_Z01QD Build/QKQ1.190825.002)",
                "Content-Type": "application/x-www-form-urlencoded",
                "ReleaseVersion": "OB52",
                "X-GA": "v1 1",
                "Connection": "Keep-Alive"
            }
            async with session.post(f"https://loginbp.ggblueshark.com/MajorLogin", data=pyl_enc, headers=ml_headers, ssl=False) as resp:
                if resp.status != 200:
                    txt = await resp.read() # Might be binary
                    return print(f"ML failed: {resp.status}")
                res_body = await resp.read()

            ml_res = MajorLoginRes_pb2.MajorLoginRes()
            try: ml_res.ParseFromString(res_body)
            except:
                cipher_dec = AES.new(FIXED_KEY, AES.MODE_CBC, FIXED_IV)
                dec_body = unpad(cipher_dec.decrypt(res_body), AES.block_size)
                ml_res.ParseFromString(dec_body)
            
            fields = {f[0].number: f[1] for f in ml_res.ListFields()}
            self.account_id = fields.get(1)
            self.session_token = fields.get(8)
            ld_url = fields.get(10)
            self.timestamp = fields.get(21) or fields.get(15)
            self.key = fields.get(22) or FIXED_KEY
            self.iv = fields.get(23) or FIXED_IV
            print(f"[+] MajorLogin success. ID: {self.account_id}")

            # 3. GetLoginData
            print("[*] GetLoginData...")
            ld_headers = ml_headers.copy()
            ld_headers["Authorization"] = f"Bearer {self.session_token}"
            ld_headers["Host"] = "clientbp.common.ggbluefox.com"
            async with session.post(f"{ld_url}/GetLoginData", data=pyl_enc, headers=ld_headers, ssl=False) as resp:
                if resp.status != 200: return print(f"GLD failed: {resp.status}")
                ld_res = PorTs_pb2.GetLoginData()
                ld_res.ParseFromString(await resp.read())
            
            target = ld_res.Online_IP_Port or ld_res.AccountIP_Port
            ip, port = target.split(":")
            print(f"[+] Found TCP: {ip}:{port}")

            # 4. TCP
            print("[*] TCP Connect...")
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(10)
            sock.connect((ip, int(port)))
            
            # Login
            token_hex = self.session_token.encode().hex()
            cipher = AES.new(self.key, AES.MODE_CBC, self.iv)
            enc_token = cipher.encrypt(pad(bytes.fromhex(token_hex), AES.block_size))
            
            acc_hex = hex(int(self.account_id))[2:]
            time_hex = format(self.timestamp, 'x')
            if len(time_hex) % 2 != 0: time_hex = "0" + time_hex
            l_hex = format(len(enc_token), 'x')
            if len(l_hex) == 1: l_hex = "0" + l_hex
            
            zeros = "000000" if len(acc_hex) == 10 else "0000000"
            head = f"0115{zeros}{acc_hex}{time_hex}00000{l_hex}"
            sock.sendall(bytes.fromhex(head) + enc_token)
            
            print("[*] Waiting for response...")
            ans = sock.recv(1024)
            print(f"[+] SUCCESS! Received {len(ans)} bytes from server.")
            print(f"Data[0:16]: {ans[:16].hex()}")
            sock.close()

if __name__ == "__main__":
    test = GloryFarmerTest("4592319746", "R4P!D-1PVZO3GQU-X64")
    asyncio.run(test.run())
