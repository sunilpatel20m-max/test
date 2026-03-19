import subprocess
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
from scapy.all import rdpcap, TCP, IP

FIXED_KEY = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
FIXED_IV  = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])

pcap_file = r'C:\Users\SKY\Documents\test1.pcapng'
packets = rdpcap(pcap_file)
streams = {}
for pkt in packets:
    if pkt.haslayer(TCP) and pkt.haslayer(IP) and pkt[IP].src == '192.168.31.240':
        key = (pkt[IP].src, pkt[TCP].sport, pkt[IP].dst, pkt[TCP].dport)
        if key not in streams: streams[key] = b''
        streams[key] += bytes(pkt[TCP].payload)

for key, data in streams.items():
    if key[3] not in [39800, 39698]: continue
    print(f'\n--- Stream {key} ---')
    offset = 0
    pkt_count = 0
    while offset < len(data) - 6:
        header = data[offset:offset+6]
        pad = header[2:4]
        lng = 0
        typ = ''
        hdr_len = 0
        
        if pad == b'\x00\x00':
            typ = header[:2].hex()
            lng = int.from_bytes(header[4:6], 'big')
            hdr_len = 6
        else:
            header7 = data[offset:offset+7]
            if len(header7) == 7 and header7[2:5] == b'\x00\x00\x00':
                typ = header7[:2].hex()
                lng = int.from_bytes(header7[5:7], 'big')
                hdr_len = 7
                
        if hdr_len > 0 and offset + hdr_len + lng <= len(data) and lng % 16 == 0 and lng > 0:
            enc = data[offset+hdr_len : offset+hdr_len+lng]
            try:
                cipher = AES.new(FIXED_KEY, AES.MODE_CBC, FIXED_IV)
                dec = cipher.decrypt(enc)
                pad_len = dec[-1]
                if 0 < pad_len <= 16:
                    dec = dec[:-pad_len]
                
                p = subprocess.Popen(['protoc', '--decode_raw'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                out, _ = p.communicate(input=dec)
                out_str = out.decode('utf-8', errors='ignore')
                print(f'[{pkt_count}] Type: {typ} Len: {lng}')
                if len(out_str.strip()) > 0:
                    for line in out_str.strip().split('\n'):
                        print('  ' + line)
                else:
                    print('  (empty/raw):', dec[:50].hex())
            except Exception as e:
                pass
            
            pkt_count += 1
            offset += hdr_len + lng
            continue
            
        offset += 1
