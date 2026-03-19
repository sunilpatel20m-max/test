import sys, json, time, socket
sys.path.insert(0, '.')

from spam import _build_login_proto, _make_glory_packet, _recv_exact
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

key = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
iv  = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])

# Load cached tokens
tokens = json.load(open('token_ind.json'))

if not tokens:
    print('[!] token_ind.json is empty - run /spam_clan first to generate tokens')
    sys.exit(1)

test_accounts = tokens[:4]
print(f'[*] Testing {len(test_accounts)} bots...\n')

for acc in test_accounts:
    uid   = acc['uid']
    token = acc['token']
    print(f'--- Bot uid={uid} ---')

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(12)
        sock.connect(('43.252.28.25', 39800))
        print(f'  [OK] Connected to server')

        proto = _build_login_proto(int(uid), token)
        pkt   = _make_glory_packet(proto, '0514', key, iv)
        sock.sendall(pkt)
        print(f'  [OK] Login sent ({len(pkt)} bytes)')

        header = _recv_exact(sock, 8)
        if header:
            enc_len = int.from_bytes(header[6:8], 'big')
            pkt_type = header[:2].hex()
            print(f'  [OK] Response header: type={pkt_type}, payload={enc_len} bytes')

            if enc_len > 0:
                body = _recv_exact(sock, enc_len)
                try:
                    cipher = AES.new(key, AES.MODE_CBC, iv)
                    dec = unpad(cipher.decrypt(body), AES.block_size)
                    print(f'  [OK] Decrypted: {dec[:50].hex()}')
                except Exception as e:
                    print(f'  [ERR] Decrypt failed: {e}')
            else:
                print(f'  [OK] Empty response = server OK')
        else:
            print(f'  [FAIL] No response header received')

        sock.close()

    except Exception as e:
        print(f'  [FAIL] {e}')

    time.sleep(0.5)
    print()

print('Done.')
