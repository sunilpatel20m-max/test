import sys
import struct
import subprocess
from Crypto.Cipher import AES

FIXED_KEY = b'\x15\x13\x12\x15\x11\x14\x17\x18\x22\x27\x1a\x1b\x17\x18\x12\x19'
FIXED_IV  = b'\x05\x03\x02\x05\x01\x04\x07\x08\x02\x07\x0a\x0b\x07\x08\x02\x09'

with open('pcap_dump.txt', 'r') as f:
    for line in f:
        line = line.strip()
        if not line: continue
        parts = line.split('\t')
        if len(parts) >= 4:
            ts, src, dst, payload = parts[0], parts[1], parts[2], parts[3]
            payload = payload.replace(',', '').replace(' ', '')
            if not payload: continue
            if src == '192.168.31.240' and len(payload) > 16:
                try:
                    raw = bytes.fromhex(payload)
                except Exception as e:
                    continue
                
                # Check for standard FF format
                offset = 0
                while offset + 8 <= len(raw):
                    length, unk0, pkt_type, unk1 = struct.unpack('<H H H H', raw[offset:offset+8])
                    if length == 0 or offset + length > len(raw):
                        break
                        
                    enc = raw[offset+8 : offset+length]
                    dec = enc
                    if len(enc) % 16 == 0 and len(enc) > 0:
                        try:
                            cipher = AES.new(FIXED_KEY, AES.MODE_CBC, FIXED_IV)
                            dec = cipher.decrypt(enc)
                        except:
                            pass
                    
                    try:
                        p = subprocess.Popen(['protoc', '--decode_raw'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                        out, err = p.communicate(input=dec)
                        out_str = out.decode('utf-8', errors='ignore')
                        if len(out_str) > 10:
                            print(f'[{ts}] C->S Type: {pkt_type} len={len(dec)}')
                            print(out_str[:300])
                            print("-" * 50)
                        elif pkt_type not in (0,): # Print something if it decodes
                            print(f'[{ts}] C->S PktType: {pkt_type} RawLen: {len(enc)}')
                    except Exception as e:
                        pass
                        
                    offset += length
