import socket
import time
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
import datetime

# Mock constants for verification
FIXED_KEY = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
FIXED_IV = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])

def test_login_header_construction(account_id, session_token):
    target_login_type = "0115"
    token_hex = session_token.encode().hex()
    cipher = AES.new(FIXED_KEY, AES.MODE_CBC, FIXED_IV)
    enc_token = cipher.encrypt(pad(bytes.fromhex(token_hex), AES.block_size))
    
    acc_hex = hex(int(account_id))[2:].zfill(16)
    ts_ns = int(time.time() * 1_000_000_000)
    ts_hex = hex(ts_ns)[2:].zfill(16)
    
    l_hex = hex(len(enc_token))[2:].zfill(8)
    
    header_hex = target_login_type + acc_hex + ts_hex + l_hex
    if len(header_hex) % 2 != 0:
        print(f"DEBUG: Odd length hex {len(header_hex)}: {header_hex}")
    header = bytes.fromhex(header_hex)
    
    print(f"Header length: {len(header)} bytes (Expected: 22)")
    print(f"Header hex: {header.hex()}")
    print(f"Opcode: {header[:2].hex()} (Expected: 0115)")
    print(f"Account ID Part: {header[2:10].hex()}")
    print(f"Timestamp Part: {header[10:18].hex()}")
    print(f"Length Part: {header[18:22].hex()}")
    
    return len(header) == 22

if __name__ == "__main__":
    # Test with sample data
    uid = "14938695478"
    token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.dummy_token"
    if test_login_header_construction(uid, token):
        print("\n[SUCCESS] Login header construction matches 22-byte requirement.")
    else:
        print("\n[FAILURE] Login header construction is incorrect.")
