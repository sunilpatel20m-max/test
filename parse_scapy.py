import sys
from scapy.all import rdpcap, TCP, IP
from Crypto.Cipher import AES
import subprocess

FIXED_KEY = b'\x15\x13\x12\x15\x11\x14\x17\x18\x22\x27\x1a\x1b\x17\x18\x12\x19'
FIXED_IV  = b'\x05\x03\x02\x05\x01\x04\x07\x08\x02\x07\x0a\x0b\x07\x08\x02\x09'

pcap_file = r'C:\Users\SKY\Documents\test1.pcapng'

try:
    packets = rdpcap(pcap_file)
except Exception as e:
    print(f"Error reading pcap: {e}")
    sys.exit(1)

# Sort by streams (src_ip, src_port, dst_ip, dst_port)
streams = {}
for pkt in packets:
    if pkt.haslayer(TCP) and pkt.haslayer(IP):
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        src_port = pkt[TCP].sport
        dst_port = pkt[TCP].dport
        
        # Only client -> server ports
        if dst_port in [39800, 39698] and src_ip == '192.168.31.240':
            key = (src_ip, src_port, dst_ip, dst_port)
            if key not in streams:
                streams[key] = b''
            # append payload
            streams[key] += bytes(pkt[TCP].payload)

print(f"Found {len(streams)} TCP streams from client to target ports (39800, 39698).")

with open('c:/Users/SKY/Desktop/glory/fix glory/GUILD-BOOST/spam.py', 'r') as f:
    pass

for key, data in streams.items():
    print(f"\nAnalyzing stream {key} (Total Payload: {len(data)} bytes)")
    
    offset = 0
    while offset < len(data):
        # We need at least the type header to check it
        if offset + 6 > len(data):
            break
            
        header = data[offset:offset+8]
        if len(header) < 6: break
        
        # Let's search for "0515" string in the stream
        # Actually, let's just attempt AES decrypt on chunks
        # Freefire header starts with type as a 4 byte string and then length as hex string
        # e.g. bytes.fromhex(header + l_hex)
        # So the packet might literally start with byte values like 0x05 0x14 0x00 ... (wait, bytes.fromhex("05140000") is 4 bytes: 05 14 00 00)
        # But earlier I saw `28 14 00 00` -> length first?
        # NO! 2814000001e0 meant length=1428? No!
        # Ah, pkt_type + "0000" + l_hex => "0514000001e0" => gets converted via bytes.fromhex to \x05\x14\x00\x00\x01\xe0 (6 bytes!)
        # The length of this header is 6 bytes!!!
        # bytes(05, 14) is the type. bytes(00, 00) is padding. bytes(01, e0) is length of AES data!!!
        # 0x01e0 = 480 bytes length.
        # Wait, 28140000... from my tshark dump: `28 14 00 00 01 e0` -> 28 14 type? What is type 0x2814? 10260?
        # 88 14 00 00 00 03 80 -> wait! 88140000000380 -> 7 bytes!
        # 88 14 (type) 00 00 00 (padding) 03 80 (len = 896)!
        # Yes! 
        pass
        
    # Let's just find ALL occurrences of matching decryptable blocks
    # iterate byte by byte
    for i in range(len(data) - 16):
        enc = data[i:i+16]
        cipher = AES.new(FIXED_KEY, AES.MODE_CBC, FIXED_IV)
        dec = cipher.decrypt(enc)
        # IF it decodes to protobuf, the first byte is usually a varint tag, e.g. 0x08 (field 1, int), 0x0A (field 1, msg/str)
        # We can just decrypt the rest of the stream from this offset, assuming the rest of the stream is the packet!
        # Usually it's better to just extract length.
        # Let's see if there's any 0x05 0x15 or 0x05 0x16 type in the stream.
        # String hex for types: "0515" -> \x05\x15.
        
    # Better: Scan for byte signature of known types
    # \x05\x14 = Login
    # \x05\x15 = Glory/Matchmaking
    # \x05\x0d = Heartbeat
    for i in range(len(data) - 6):
        b0, b1 = data[i], data[i+1]
        
        # Check if padding is zero
        if data[i+2] == 0:
            hdr_len = 0
            payload_len = 0
            
            # Case 1: 6 byte header (type + 0000 + len1 + len2)
            if data[i+2] == 0 and data[i+3] == 0:
                payload_len = (data[i+4] << 8) | data[i+5]
                hdr_len = 6
                
            # Case 2: 7 byte header (type + 000000 + len1 + len2) (actually 6 hex chars = 3 bytes padding)
            # wait, type (2), "00000" (5 hex chars is 2.5 bytes? NO! bytes.fromhex "00000" is INVALID!!
            # IN spam.py: "00000" + "1e6" -> "000001e6" -> 4 bytes. Total 2+4 = 6 bytes!!! ALWAYS 6 bytes??
            # Let's check spam.py: 
            # len(l_hex)=1 -> l_hex = 0x
            # len(l_hex)=2 -> "000000" + XX -> 8 hex chars = 4 bytes. + pkt_type(4 chars) = 8 chars = 4 bytes?  NO, 12 chars = 6 bytes!
            # len(l_hex)=3 -> "00000" + XXX -> 8 chars = 4 bytes. total 6 bytes.
            # len(l_hex)=4 -> "0000" + XXXX -> 8 chars = 4 bytes. total 6 bytes.
            # ALWAYS 6 BYTES HEADER!!!
            
            if hdr_len == 6 and payload_len > 0 and payload_len % 16 == 0 and i + hdr_len + payload_len <= len(data):
                pkt_type = (b0 << 8) | b1
                enc_payload = data[i+hdr_len : i+hdr_len+payload_len]
                try:
                    cipher = AES.new(FIXED_KEY, AES.MODE_CBC, FIXED_IV)
                    dec = cipher.decrypt(enc_payload)
                    padding_len = dec[-1]
                    if padding_len <= 16:
                        dec_unpad = dec[:-padding_len]
                    else:
                        dec_unpad = dec
                        
                    # Let's protoc it
                    p = subprocess.Popen(['protoc', '--decode_raw'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    out, err = p.communicate(input=dec_unpad)
                    out_str = out.decode('utf-8', errors='ignore')
                    
                    if len(out_str) > 5:
                        print(f"--- Found Packet at offset {i} ---")
                        print(f"Type: {hex(pkt_type)} (len: {payload_len})")
                        print(out_str[:300])
                        print()
                except Exception as e:
                    pass
