import string
from scapy.all import rdpcap, TCP, IP
from Crypto.Cipher import AES

FIXED_KEY = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
FIXED_IV  = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])
printable = set(string.printable.encode())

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
    found_matches = set()
    
    for offset in range(len(data) - 16):
        # We try larger chunks representing packets
        for chunk_len in [32, 64, 128, 256, 512, 1024, 2048, 4096, 8192]:
            if offset + chunk_len > len(data): continue
            enc = data[offset:offset+chunk_len]
            cipher = AES.new(FIXED_KEY, AES.MODE_CBC, FIXED_IV)
            dec = cipher.decrypt(enc)
            
            strs = []
            curr = []
            for b in dec:
                if b in printable and b not in b'\n\r\t\x0b\x0c': 
                    curr.append(chr(b))
                else:
                    if len(curr) >= 4: strs.append(''.join(curr))
                    curr = []
            if len(curr) >= 4: strs.append(''.join(curr))
            
            joined = ' '.join(strs)
            
            keywords = ['Match', 'samsung', 'Region', 'BotMode', '1.120', 'Pony', 'Clash', 'Rank', 'group', 'join']
            if any(k in joined for k in keywords):
                if offset not in found_matches:
                    print(f'Offset {offset} (len {chunk_len}): {" | ".join(strs)}')
                    found_matches.add(offset)
                
